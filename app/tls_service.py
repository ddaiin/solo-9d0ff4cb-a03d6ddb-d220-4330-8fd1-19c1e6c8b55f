"""面向 api.local 的 HTTPS 演示服务。

关键能力：
* 使用标准库 ssl.SSLContext，从 CertificateStore 的现役版本文件加载证书；
* 后台线程轮询 current.json，发现新版本即构建新 SSLContext 并原子替换，
  已建立的 TLS 连接仍持有旧 context，会用旧证书把在途请求处理完，
  只有新握手使用新证书；
* /slow 端点模拟耗时请求，用于验证换证不中断在途请求；
* 重载失败时保留上一个可用 context，服务不中断。

双向 TLS（mTLS，默认关闭，MTLS_ENABLED=1 启用）：
* 启用后 SSLContext 加载演示 CA（或 MTLS_CA_FILE 指定的 CA）并设置
  CERT_REQUIRED——没有受信客户端证书的握手在 TLS 层直接被拒绝；
* 吊销检查分两层，均按证书序列号查询 RevocationStore：
    1. 新连接：握手完成后在 verify_request 里检查，已吊销立即关闭连接；
    2. keep-alive 已建立连接：每个请求进入处理前复查，已吊销返回 403
       并关闭连接；已经开始处理的请求（如 /slow）不受吊销影响，照常完成。
* 未启用时行为与原先完全一致（不要求客户端证书）。
"""

from __future__ import annotations

import http.server
import json
import os
import ssl
import threading
import time
from pathlib import Path

from cryptography import x509

from .cert_store import CertificateStore
from .demo_pki import default_demo_dir, ensure_demo_pki
from .revocation import RevocationStore

POLL_INTERVAL = float(os.environ.get("CERT_POLL_INTERVAL", "0.5"))


def env_bool(name: str, default: bool = False) -> bool:
    raw = os.environ.get(name)
    if raw is None:
        return default
    return raw.strip().lower() in ("1", "true", "yes", "on")


class RotatingSSLContext:
    """持有当前 SSLContext，按 current.json 版本号热切换。"""

    def __init__(self, store: CertificateStore, mtls_ca_file: str | None = None):
        self._store = store
        self._mtls_ca_file = mtls_ca_file
        self._lock = threading.Lock()
        self._context: ssl.SSLContext | None = None
        self._loaded_version: int | None = None
        self.reload(initial=True)
        if self._context is None:
            raise RuntimeError(
                "初始 SSLContext 构建失败，请检查证书文件"
                + (f"与 mTLS CA 文件 {mtls_ca_file!r}" if mtls_ca_file else "")
            )

    @property
    def loaded_version(self) -> int | None:
        return self._loaded_version

    def get(self) -> ssl.SSLContext:
        with self._lock:
            assert self._context is not None
            return self._context

    def _build_context(self, cert_path: Path, key_path: Path) -> ssl.SSLContext:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        # 显式给出最小版本，避免演示环境与系统默认值差异
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        ctx.load_cert_chain(certfile=str(cert_path), keyfile=str(key_path))
        if self._mtls_ca_file:
            # 启用 mTLS：只信任指定 CA 签发的客户端证书
            ctx.load_verify_locations(cafile=self._mtls_ca_file)
            ctx.verify_mode = ssl.CERT_REQUIRED
        return ctx

    def reload(self, initial: bool = False) -> bool:
        """检查现役版本是否变化并重新加载。返回是否发生了切换。"""
        try:
            version = self._store._read_current_version()
            if version is None:
                return False
            if not initial and version == self._loaded_version:
                return False
            cert_path, key_path = self._store.current_paths()
            ctx = self._build_context(cert_path, key_path)
            with self._lock:
                old = self._context
                self._context = ctx
                self._loaded_version = version
            # 旧 context 不主动关闭：正在处理的连接仍在使用它，
            # 等连接结束后由 GC/OpenSSL 自行释放。
            del old
            return True
        except (ssl.SSLError, OSError, FileNotFoundError, json.JSONDecodeError, KeyError) as exc:
            # 落盘已是原子操作，这里主要防御外部误删；保留旧 context 继续服务
            print(f"[tls] 证书重载失败，保留版本 {self._loaded_version}: {exc!r}", flush=True)
            return False

    def watch_forever(self) -> None:
        while True:
            time.sleep(POLL_INTERVAL)
            try:
                if self.reload():
                    print(f"[tls] 已热切换到证书版本 {self._loaded_version}", flush=True)
            except Exception as exc:  # 守护线程绝不能死
                print(f"[tls] 轮询异常（已忽略）: {exc!r}", flush=True)


class MTLSPolicy:
    """mTLS 访问策略：按吊销列表把关新连接与 keep-alive 后续请求。"""

    def __init__(self, revocations: RevocationStore):
        self._revocations = revocations

    @staticmethod
    def peer_serial(tls_sock: ssl.SSLSocket) -> int | None:
        """从已握手的 TLS 连接取对端证书序列号；无证书/解析失败返回 None。"""
        try:
            der = tls_sock.getpeercert(binary_form=True)
        except (ssl.SSLError, OSError):
            return None
        if not der:
            return None
        try:
            return x509.load_der_x509_certificate(der).serial_number
        except ValueError:
            return None

    def is_revoked(self, serial: int) -> bool:
        return self._revocations.is_revoked(serial)

    def connection_allowed(self, tls_sock: ssl.SSLSocket, addr: object = "") -> bool:
        """新连接准入（握手刚完成时调用）。已吊销 → 拒绝并关闭。"""
        serial = self.peer_serial(tls_sock)
        if serial is None:
            print(f"[mtls] 拒绝 {addr}：未提供可解析的客户端证书", flush=True)
            return False
        if self._revocations.is_revoked(serial):
            print(
                f"[mtls] 拒绝 {addr}：客户端证书已吊销 serial={hex(serial)}",
                flush=True,
            )
            return False
        return True


class DemoHandler(http.server.BaseHTTPRequestHandler):
    server_version = "CertRotateDemo/1.1"
    # HTTP/1.1 保持连接，使“已建立连接上的后续请求”真实存在；
    # 所有响应都带 Content-Length，满足 1.1 的成帧要求。
    protocol_version = "HTTP/1.1"

    def _json(self, code: int, payload: dict, extra_headers: dict | None = None) -> None:
        body = json.dumps(payload, ensure_ascii=False).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        for name, value in (extra_headers or {}).items():
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(body)

    def _mtls_allows_request(self) -> bool:
        """每个请求进入处理前的吊销复查。

        只在请求边界检查：已经开始处理的请求（如 /slow）会照常完成；
        吊销后同一条 keep-alive 连接上的后续请求得到 403 且连接被关闭。
        """
        policy: MTLSPolicy | None = getattr(self.server, "mtls_policy", None)
        if policy is None:
            return True
        serial = policy.peer_serial(self.connection)
        if serial is not None and not policy.is_revoked(serial):
            return True
        detail = (
            "客户端证书已被吊销"
            if serial is not None
            else "缺少可解析的客户端证书"
        )
        print(
            f"[mtls] 拒绝后续请求 path={self.path} "
            f"serial={hex(serial) if serial is not None else '-'}",
            flush=True,
        )
        self._json(
            403,
            {
                "detail": detail,
                "serial_hex": hex(serial) if serial is not None else None,
            },
            extra_headers={"Connection": "close"},
        )
        self.close_connection = True
        return False

    def do_GET(self) -> None:  # noqa: N802 - stdlib 命名
        if not self._mtls_allows_request():
            return
        if self.path in ("/", "/health"):
            self._json(200, {"status": "ok", "service": "https-demo"})
        elif self.path.startswith("/slow"):
            # ?seconds=3，默认 3 秒，上限 30 秒
            from urllib.parse import parse_qs, urlparse

            qs = parse_qs(urlparse(self.path).query)
            try:
                seconds = min(max(float(qs.get("seconds", ["3"])[0]), 0), 30)
            except ValueError:
                seconds = 3
            time.sleep(seconds)
            self._json(200, {"status": "ok", "slept_seconds": seconds})
        else:
            self._json(404, {"detail": "not found"})

    def log_message(self, fmt: str, *args) -> None:  # 安静一点
        print(f"[tls] {self.address_string()} {fmt % args}", flush=True)


class ThreadingHTTPServerTLS(http.server.ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, addr, handler, rotating_ctx: RotatingSSLContext,
                 mtls_policy: MTLSPolicy | None = None):
        super().__init__(addr, handler)
        self._rotating_ctx = rotating_ctx
        self.mtls_policy = mtls_policy

    def get_request(self):
        # 每次新连接用“当前最新”的 context 包装；连接建立后 context
        # 再被替换也不影响这条连接（SSLObject 已固化自己的证书配置）。
        sock, addr = self.socket.accept()
        ctx = self._rotating_ctx.get()
        try:
            tls_sock = ctx.wrap_socket(sock, server_side=True)
        except Exception:
            sock.close()
            raise
        return tls_sock, addr

    def verify_request(self, request, client_address) -> bool:
        """握手完成后、派发线程前的准入检查（socketserver 钩子）。

        返回 False 时框架直接关闭连接，客户端表现为连接被 reset/EOF，
        即“持已吊销证书的新连接请求被拒绝”。
        """
        policy = self.mtls_policy
        if policy is None:
            return True
        try:
            return policy.connection_allowed(request, client_address)
        except Exception as exc:  # 准入检查本身异常 → 安全起见拒绝
            print(f"[mtls] 连接准入检查异常，拒绝 {client_address}: {exc!r}", flush=True)
            return False


def serve(
    data_dir: str,
    host: str = "0.0.0.0",
    port: int = 8443,
    mtls_enabled: bool | None = None,
    mtls_ca_file: str | None = None,
    demo_dir: str | None = None,
) -> None:
    store = CertificateStore(data_dir)
    store.cleanup_temp()
    store.bootstrap()

    if mtls_enabled is None:
        mtls_enabled = env_bool("MTLS_ENABLED")
    demo_dir = demo_dir or os.environ.get("MTLS_DEMO_DIR") or default_demo_dir(data_dir)

    mtls_policy: MTLSPolicy | None = None
    ca_file: str | None = None
    if mtls_enabled:
        # 确保演示 CA/客户端证书就绪（幂等），再以其为信任锚
        pki = ensure_demo_pki(demo_dir)
        ca_file = (
            mtls_ca_file
            or os.environ.get("MTLS_CA_FILE")
            or pki["ca"]["cert_path"]
        )
        mtls_policy = MTLSPolicy(RevocationStore(data_dir))

    rotating_ctx = RotatingSSLContext(store, mtls_ca_file=ca_file)

    watcher = threading.Thread(
        target=rotating_ctx.watch_forever, name="cert-watcher", daemon=True
    )
    watcher.start()

    server = ThreadingHTTPServerTLS((host, port), DemoHandler, rotating_ctx, mtls_policy)
    mode = (
        f"mTLS 启用（CA: {ca_file}，无受信客户端证书的握手将被拒绝）"
        if mtls_enabled
        else "mTLS 未启用（保持原访问方式）"
    )
    print(
        f"[tls] HTTPS 演示服务监听 {host}:{port}，"
        f"现役证书版本 v{rotating_ctx.loaded_version}，{mode}",
        flush=True,
    )
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.shutdown()
        server.server_close()


if __name__ == "__main__":
    serve(
        data_dir=os.environ.get("CERT_DATA_DIR", "/data/certs"),
        host=os.environ.get("TLS_HOST", "0.0.0.0"),
        port=int(os.environ.get("TLS_PORT", "8443")),
    )
