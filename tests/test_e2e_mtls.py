"""端到端测试（mTLS 启用）：真实进程启动 uvicorn 管理面与 TLS 演示服务。

覆盖：
  M-1 启用 mTLS 后，无客户端证书 / 不受信客户端证书的握手被拒绝，
      持演示 CA 签发证书的客户端正常访问；
  M-2 按序列号吊销后：新连接被拒、重复提交幂等、吊销列表可查、
      其他未吊销客户端不受影响；
  M-3 已建立 keep-alive 连接：在途慢请求照常完成，后续请求 403，
      同证书新连接被拒；
  M-4 mTLS 下服务端换证仍生效（新握手呈现新指纹）；
  M-5 重启 TLS 服务后吊销记录继续生效，未吊销客户端不受影响。
"""

from __future__ import annotations

import http.client
import json
import os
import socket
import ssl
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT))
# 支持 `python -I`：隔离模式忽略 PYTHONPATH，显式加入外部依赖目录（若存在）
_deps = Path("/tmp/pydeps")
if _deps.is_dir():
    sys.path.insert(0, str(_deps))

from app.cert_store import fingerprint_sha256, generate_self_signed_cert  # noqa: E402
from tests.helpers import (  # noqa: E402
    http_get,
    https_get,
    make_client_ctx,
    post_revoke,
    post_rotate,
    tls_handshake_fingerprint_with_ctx,
)

# 连接被服务器关闭/重置时客户端可能看到的异常
REJECT_EXCEPTIONS = (
    ssl.SSLError,
    http.client.HTTPException,  # 含 RemoteDisconnected / BadStatusLine
    ConnectionError,            # 含 ConnectionResetError
    OSError,
)


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class MTlsE2ETestCase(unittest.TestCase):
    procs: list[subprocess.Popen] = []
    log_handles: list = []
    data_dir: str = ""
    mgmt_port = 0
    tls_port = 0
    log_dir = ""
    demo_dir = ""

    @classmethod
    def setUpClass(cls):
        cls.data_dir = tempfile.mkdtemp(prefix="mtls-e2e-data-")
        cls.log_dir = tempfile.mkdtemp(prefix="mtls-e2e-logs-")
        cls.demo_dir = str(Path(cls.data_dir) / "mtls-demo")
        cls.mgmt_port = free_port()
        cls.tls_port = free_port()
        base_env = os.environ.copy()
        base_env["CERT_DATA_DIR"] = cls.data_dir
        base_env["CERT_POLL_INTERVAL"] = "0.3"
        base_env["MTLS_ENABLED"] = "1"
        extra_paths = [str(REPO_ROOT)] + [
            p for p in sys.path if p and Path(p).is_dir() and p != str(REPO_ROOT)
        ]
        base_env["PYTHONPATH"] = os.pathsep.join(dict.fromkeys(extra_paths))
        cls._base_env = base_env

        cls._spawn(
            [sys.executable, "-m", "uvicorn", "app.main:app",
             "--host", "127.0.0.1", "--port", str(cls.mgmt_port)],
            base_env,
            "mgmt.log",
        )
        cls._wait_http(f"http://127.0.0.1:{cls.mgmt_port}/health", timeout=30)

        cls._spawn_tls("tls.log")
        cls._wait_tls_ready(timeout=30)

    @classmethod
    def _spawn(cls, cmd, env, log_name):
        log = open(Path(cls.log_dir) / log_name, "wb")
        cls.log_handles.append(log)
        proc = subprocess.Popen(
            cmd, cwd=str(REPO_ROOT), env=env, stdout=log, stderr=subprocess.STDOUT
        )
        cls.procs.append(proc)
        return proc

    @classmethod
    def _spawn_tls(cls, log_name):
        env = {
            **cls._base_env,
            "TLS_HOST": "127.0.0.1",
            "TLS_PORT": str(cls.tls_port),
        }
        return cls._spawn([sys.executable, "-m", "app.tls_service"], env, log_name)

    @classmethod
    def _wait_http(cls, url, timeout=20):
        import urllib.request

        deadline = time.time() + timeout
        last_err = None
        while time.time() < deadline:
            try:
                urllib.request.urlopen(url, timeout=2).read()
                return
            except Exception as exc:  # noqa: BLE001
                last_err = exc
                time.sleep(0.3)
        raise RuntimeError(f"管理面未就绪: {last_err}")

    @classmethod
    def _client_paths(cls, name: str) -> tuple[str, str]:
        base = Path(cls.demo_dir) / "clients"
        return str(base / f"{name}.pem"), str(base / f"{name}.key")

    @classmethod
    def _client_ctx(cls, name: str | None) -> ssl.SSLContext:
        if name is None:
            return make_client_ctx()
        cert, key = cls._client_paths(name)
        return make_client_ctx(cert, key)

    @classmethod
    def _wait_tls_ready(cls, timeout=20):
        """mTLS 下就绪判定：持有效客户端证书能拿到 200。"""
        deadline = time.time() + timeout
        last_err = None
        while time.time() < deadline:
            try:
                ctx = cls._client_ctx("ops-admin")
                status, _ = https_get(cls.tls_port, "/health", ctx)
                if status == 200:
                    return
            except Exception as exc:  # noqa: BLE001
                last_err = exc
                time.sleep(0.3)
        raise RuntimeError(f"TLS 服务未就绪: {last_err}")

    @classmethod
    def tearDownClass(cls):
        for proc in cls.procs:
            proc.terminate()
        for proc in cls.procs:
            try:
                proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                proc.kill()
        for handle in cls.log_handles:
            handle.close()

    # ------------------------------------------------------------------ #
    # 工具
    # ------------------------------------------------------------------ #

    def _assert_rejected(self, ctx: ssl.SSLContext, what: str) -> None:
        """断言：用该 ctx 发起的请求无法完成（连接被关闭/重置）。"""
        try:
            status, body = https_get(self.tls_port, "/health", ctx)
        except REJECT_EXCEPTIONS:
            return  # 符合预期
        self.fail(f"{what} 应当被拒绝，实际得到 {status}: {body[:200]!r}")

    def _demo_serial(self, name: str) -> str:
        status, payload = http_get(self.mgmt_port, "/demo-pki/clients")
        self.assertEqual(status, 200, payload)
        for c in payload["clients"]:
            if c["name"] == name:
                return c["serial_number"]
        self.fail(f"演示客户端 {name} 不存在: {payload}")

    def _wait_handshake_fp(self, ctx: ssl.SSLContext, expected_fp: str,
                           timeout: float = 10.0) -> None:
        deadline = time.time() + timeout
        seen = ""
        while time.time() < deadline:
            try:
                seen = tls_handshake_fingerprint_with_ctx(self.tls_port, ctx)
                if seen == expected_fp:
                    return
            except Exception:  # noqa: BLE001
                pass
            time.sleep(0.3)
        self.fail(f"新握手未在 {timeout}s 内呈现期望指纹，最后见到: {seen}")

    # ------------------------------------------------------------------ #
    # M-1 握手准入
    # ------------------------------------------------------------------ #

    def test_01_handshake_requires_trusted_client_cert(self):
        # /docs 可访问，且 mTLS 状态端点报告已启用
        status, body = http_get(self.mgmt_port, "/docs")
        self.assertEqual(status, 200)
        status, mtls = http_get(self.mgmt_port, "/mtls/status")
        self.assertEqual(status, 200)
        self.assertTrue(mtls["mtls_enabled"])
        self.assertEqual(len(mtls["clients"]), 3)
        self.assertIsNotNone(mtls["ca"])

        # 1) 无客户端证书 → 拒绝
        self._assert_rejected(make_client_ctx(), "无客户端证书")

        # 2) 非演示 CA 签发的自签客户端证书 → 拒绝
        cert_pem, key_pem, _ = generate_self_signed_cert(["rogue-client"])
        rogue_dir = tempfile.mkdtemp(prefix="rogue-client-")
        cert_path = Path(rogue_dir) / "rogue.pem"
        key_path = Path(rogue_dir) / "rogue.key"
        cert_path.write_bytes(cert_pem)
        key_path.write_bytes(key_pem)
        self._assert_rejected(
            make_client_ctx(str(cert_path), str(key_path)), "不受信客户端证书"
        )

        # 3) 演示 CA 签发的客户端证书 → 正常访问
        for name in ("collector-01", "collector-02", "ops-admin"):
            status, body = https_get(self.tls_port, "/health", self._client_ctx(name))
            self.assertEqual(status, 200, (name, body))
            self.assertIn(b"ok", body)

    # ------------------------------------------------------------------ #
    # M-2 吊销 → 新连接拒绝；幂等；不影响其他客户端
    # ------------------------------------------------------------------ #

    def test_02_revoke_blocks_new_connections(self):
        serial = self._demo_serial("collector-01")

        # 吊销前基线：可用
        status, _ = https_get(self.tls_port, "/health", self._client_ctx("collector-01"))
        self.assertEqual(status, 200)

        # 非法序列号 → 400
        status, payload = post_revoke(self.mgmt_port, "not-a-serial")
        self.assertEqual(status, 400, payload)

        # 吊销
        status, payload = post_revoke(self.mgmt_port, serial, reason="采集器证书疑似泄露")
        self.assertEqual(status, 200, payload)
        self.assertTrue(payload["created"])
        self.assertTrue(payload["mtls_enabled"])
        self.assertEqual(payload["entry"]["serial_number"], serial)
        self.assertEqual(payload["entry"]["reason"], "采集器证书疑似泄露")

        # 重复提交 → 幂等，不新增记录
        status, again = post_revoke(self.mgmt_port, serial, reason="重复提交")
        self.assertEqual(status, 200, again)
        self.assertFalse(again["created"])
        self.assertEqual(again["entry"]["revoked_at"], payload["entry"]["revoked_at"])
        # 十六进制形式查询同一序列号
        status, listing = http_get(self.mgmt_port, "/certificates/revocations")
        self.assertEqual(status, 200)
        self.assertEqual(listing["count"], 1)
        status, one = http_get(
            self.mgmt_port, f"/certificates/revocations/{hex(int(serial))}"
        )
        self.assertEqual(status, 200, one)
        self.assertTrue(one["revoked"])
        self.assertEqual(one["entry"]["serial_number"], serial)

        # 吊销后：该证书新连接被拒
        self._assert_rejected(self._client_ctx("collector-01"), "已吊销证书的新连接")

        # 其他客户端不受影响
        for name in ("collector-02", "ops-admin"):
            status, _ = https_get(self.tls_port, "/health", self._client_ctx(name))
            self.assertEqual(status, 200, name)

    # ------------------------------------------------------------------ #
    # M-3 在途请求完成；同连接后续请求 403；同证书新连接拒绝
    # ------------------------------------------------------------------ #

    def test_03_inflight_completes_followup_rejected(self):
        serial = self._demo_serial("collector-02")
        cert, key = self._client_paths("collector-02")
        ctx = make_client_ctx(cert, key)

        conn = http.client.HTTPSConnection(
            "127.0.0.1", self.tls_port, context=ctx, timeout=15
        )
        # 发起 3 秒慢请求（keep-alive 连接，请求开始处理）
        conn.request("GET", "/slow?seconds=3")
        time.sleep(1.0)  # 确保服务端已进入 /slow 处理

        # 慢请求处理期间吊销该证书
        status, payload = post_revoke(self.mgmt_port, serial, reason="M-3 测试吊销")
        self.assertEqual(status, 200, payload)
        self.assertTrue(payload["created"])

        # 已开始的请求必须完成
        resp = conn.getresponse()
        body = resp.read()
        self.assertEqual(resp.status, 200, body)
        self.assertIn(b'"status": "ok"', body)

        # 同一连接上的后续请求 → 403，且服务器关闭连接
        conn.request("GET", "/health")
        resp2 = conn.getresponse()
        body2 = resp2.read()
        self.assertEqual(resp2.status, 403, body2)
        self.assertIn("吊销".encode("utf-8"), body2)
        conn.close()

        # 该证书新连接 → 拒绝
        self._assert_rejected(make_client_ctx(cert, key), "M-3 吊销后的新连接")

    # ------------------------------------------------------------------ #
    # M-4 mTLS 下换证仍生效
    # ------------------------------------------------------------------ #

    def test_04_rotation_still_works_with_mtls(self):
        _, current = http_get(self.mgmt_port, "/certificates/current")
        old_fp = current["fingerprint_sha256"]
        admin_ctx = self._client_ctx("ops-admin")
        self._wait_handshake_fp(admin_ctx, old_fp)

        cert_pem, key_pem, cert = generate_self_signed_cert(["api.local"])
        new_fp = fingerprint_sha256(cert)
        status, payload = post_rotate(self.mgmt_port, cert_pem, key_pem)
        self.assertEqual(status, 200, payload)
        self.assertTrue(payload["changed"])

        # 持有效客户端证书的新握手呈现新证书
        self._wait_handshake_fp(admin_ctx, new_fp)
        status, body = https_get(self.tls_port, "/health", admin_ctx)
        self.assertEqual(status, 200, body)

        # 已吊销证书即使在新 context 下依然被拒
        self._assert_rejected(self._client_ctx("collector-01"), "换证后已吊销证书")

    # ------------------------------------------------------------------ #
    # M-5 重启后吊销记录继续生效
    # ------------------------------------------------------------------ #

    def test_05_restart_preserves_revocations(self):
        # 吊销记录已在磁盘上
        disk = json.loads(
            (Path(self.data_dir) / "revocations.json").read_text(encoding="utf-8")
        )
        self.assertEqual(len(disk["revocations"]), 2)

        # 重启 TLS 进程
        tls_proc = self.procs[-1]
        tls_proc.terminate()
        tls_proc.wait(timeout=10)
        self.procs.pop()
        self.log_handles.pop().close()
        self._spawn_tls("tls-restart.log")
        self._wait_tls_ready(timeout=30)

        # 已吊销的两张证书仍然被拒
        self._assert_rejected(self._client_ctx("collector-01"), "重启后 collector-01")
        self._assert_rejected(self._client_ctx("collector-02"), "重启后 collector-02")
        # 未吊销客户端照常
        status, body = https_get(self.tls_port, "/health", self._client_ctx("ops-admin"))
        self.assertEqual(status, 200, body)

        # 管理面视角：吊销记录仍是两条
        status, listing = http_get(self.mgmt_port, "/certificates/revocations")
        self.assertEqual(status, 200)
        self.assertEqual(listing["count"], 2)


if __name__ == "__main__":
    unittest.main(verbosity=2)
