"""客户端证书吊销列表（按序列号）的持久化与查询。

存储文件：``<DATA_DIR>/revocations.json``，结构::

    {"version": 1, "revocations": [
        {"serial_number": "123...", "serial_hex": "0x...",
         "revoked_at": "...", "reason": "...", "source": "mgmt-api"}
    ]}

设计要点：
* **并发安全**：读-改-写全程持有 ``fcntl.flock`` 跨进程互斥锁，
  并发吊销被串行化，不会丢失更新；同一序列号重复提交幂等返回已有条目。
* **原子落盘**：先写临时文件并 fsync，再 ``os.replace`` 原子替换，
  最后 fsync 目录。任何一步失败，旧文件保持完整，内存缓存也不更新，
  即“写入失败保留此前完整状态”。
* **读取缓存**：按 ``(mtime_ns, size)`` 签名缓存解析结果；
  文件损坏或读取失败时**保留上一份已知良好快照**——
  已吊销的证书绝不会因为一次读取错误而重新放行。
* **重启语义**：状态全部在磁盘上，进程重启后吊销记录照常生效。
"""

from __future__ import annotations

import datetime as _dt
import fcntl
import json
import os
import threading
from pathlib import Path


class RevocationError(Exception):
    """吊销列表文件损坏或读写失败。"""


def parse_serial(text: str) -> int:
    """把用户输入的序列号解析为正整数。

    支持十进制（``"12345"``）与十六进制（``"0x1A2B"``，大小写不限）。
    """
    if not isinstance(text, str):
        raise ValueError("序列号必须是字符串")
    s = text.strip()
    if not s:
        raise ValueError("序列号为空")
    try:
        if s.lower().startswith("0x"):
            value = int(s, 16)
        else:
            value = int(s, 10)
    except ValueError:
        raise ValueError(
            f"无法解析序列号: {text!r}（支持十进制或 0x 开头的十六进制）"
        ) from None
    if value <= 0:
        raise ValueError("序列号必须为正整数")
    return value


def _now_iso() -> str:
    return _dt.datetime.now(_dt.timezone.utc).isoformat()


class RevocationStore:
    """吊销列表的读写入口。读路径无线程安全问题（内部有缓存锁）。"""

    FILE_NAME = "revocations.json"

    def __init__(self, data_dir: str | os.PathLike):
        self.data_dir = Path(data_dir)
        self.path = self.data_dir / self.FILE_NAME
        self.lock_path = self.data_dir / ".revoke.lock"
        self.data_dir.mkdir(parents=True, exist_ok=True)
        self._cache_lock = threading.Lock()
        self._sig: tuple[int, int] | None = None
        self._entries: tuple[dict, ...] = ()
        self._serials: frozenset[int] = frozenset()

    # ------------------------------------------------------------------ #
    # 读取
    # ------------------------------------------------------------------ #

    @staticmethod
    def _parse_payload(raw: str) -> list[dict]:
        try:
            payload = json.loads(raw)
            entries = payload["revocations"]
            if not isinstance(entries, list):
                raise TypeError("revocations 不是列表")
            for e in entries:
                if int(e["serial_number"]) <= 0:
                    raise ValueError("serial_number 非正整数")
            return list(entries)
        except (json.JSONDecodeError, KeyError, TypeError, ValueError) as exc:
            raise RevocationError(f"吊销列表文件损坏: {exc}") from exc

    def _read_entries_fresh(self) -> list[dict]:
        """直接读文件；不存在视为空列表，损坏抛 RevocationError。"""
        try:
            raw = self.path.read_text(encoding="utf-8")
        except FileNotFoundError:
            return []
        return self._parse_payload(raw)

    def _refresh_cache(self) -> None:
        """按文件签名刷新缓存；解析失败保留旧快照并告警。"""
        try:
            st = self.path.stat()
            sig: tuple[int, int] | None = (st.st_mtime_ns, st.st_size)
        except FileNotFoundError:
            sig = None
        except OSError as exc:
            print(f"[revocation] stat 吊销列表失败，保留旧快照: {exc!r}", flush=True)
            return

        with self._cache_lock:
            if sig == self._sig:
                return
        if sig is None:
            with self._cache_lock:
                self._sig = None
                self._entries = ()
                self._serials = frozenset()
            return

        # 在缓存锁外解析，避免阻塞其他读线程
        try:
            entries = self._read_entries_fresh()
        except RevocationError as exc:
            # 关键安全属性：绝不因一次读取失败丢弃已知吊销记录
            print(f"[revocation] 读取吊销列表失败，保留上一份快照: {exc}", flush=True)
            return
        serials = frozenset(int(e["serial_number"]) for e in entries)
        with self._cache_lock:
            self._sig = sig
            self._entries = tuple(entries)
            self._serials = serials

    def is_revoked(self, serial: int) -> bool:
        """查询序列号是否已吊销（TLS 网关每次新连接/每个请求都会调用）。"""
        self._refresh_cache()
        with self._cache_lock:
            return int(serial) in self._serials

    def list_entries(self) -> list[dict]:
        """管理面展示用：总是读最新文件；文件损坏抛 RevocationError。"""
        return self._read_entries_fresh()

    def find_entry(self, serial: int) -> dict | None:
        for e in self._read_entries_fresh():
            if int(e["serial_number"]) == int(serial):
                return e
        return None

    # ------------------------------------------------------------------ #
    # 写入
    # ------------------------------------------------------------------ #

    def _atomic_write(self, entries: list[dict]) -> None:
        """临时文件 + fsync + os.replace + 目录 fsync；失败不触碰旧文件。"""
        payload = json.dumps(
            {"version": 1, "revocations": entries},
            indent=2,
            ensure_ascii=False,
        )
        tmp = self.data_dir / f".{self.FILE_NAME}.{os.getpid()}.new"
        try:
            with open(tmp, "w", encoding="utf-8") as fh:
                fh.write(payload)
                fh.flush()
                os.fsync(fh.fileno())
            os.replace(tmp, self.path)
            dir_fd = os.open(str(self.data_dir), os.O_RDONLY)
            try:
                os.fsync(dir_fd)
            finally:
                os.close(dir_fd)
        except BaseException:
            # 清理临时文件；旧 revocations.json 一个字节都没被动过
            try:
                tmp.unlink()
            except FileNotFoundError:
                pass
            raise

    def revoke(
        self,
        serial: int,
        reason: str = "",
        source: str = "mgmt-api",
    ) -> tuple[dict, bool]:
        """吊销指定序列号，返回 (条目, 是否新建)。

        重复提交同一序列号是幂等 no-op：返回已存在的条目与 False。
        文件损坏时报错且不落盘——绝不基于未知状态覆盖写。
        """
        serial = int(serial)
        if serial <= 0:
            raise ValueError("序列号必须为正整数")
        lock = open(self.lock_path, "a+")
        try:
            fcntl.flock(lock.fileno(), fcntl.LOCK_EX)
            entries = self._read_entries_fresh()  # 锁内读最新；损坏则抛错且不写
            for e in entries:
                if int(e["serial_number"]) == serial:
                    self._refresh_cache()
                    return e, False
            entry = {
                "serial_number": str(serial),
                "serial_hex": hex(serial),
                "revoked_at": _now_iso(),
                "reason": reason or "",
                "source": source,
            }
            self._atomic_write(entries + [entry])  # 失败则抛错，旧文件完整
            self._refresh_cache()
            return entry, True
        finally:
            lock.close()
