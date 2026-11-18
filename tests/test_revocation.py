"""RevocationStore 单元测试：序列号解析、幂等、并发、原子写与失败恢复。"""

from __future__ import annotations

import json
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
# 支持 `python -I`：隔离模式忽略 PYTHONPATH，显式加入外部依赖目录（若存在）
_deps = Path("/tmp/pydeps")
if _deps.is_dir():
    sys.path.insert(0, str(_deps))

from app.revocation import RevocationError, RevocationStore, parse_serial  # noqa: E402


class ParseSerialTests(unittest.TestCase):
    def test_decimal_and_hex(self):
        self.assertEqual(parse_serial("12345"), 12345)
        self.assertEqual(parse_serial("0x1a2B"), 0x1A2B)
        self.assertEqual(parse_serial("0XFF"), 255)
        self.assertEqual(parse_serial("  42  "), 42)
        self.assertEqual(parse_serial("0x10"), parse_serial("16"))

    def test_invalid_rejected(self):
        for bad in ("", "   ", "abc", "0x", "0xzz", "12.5", "-3", "0", "-0x1"):
            with self.assertRaises(ValueError, msg=bad):
                parse_serial(bad)
        with self.assertRaises(ValueError):
            parse_serial(None)  # type: ignore[arg-type]


class RevocationStoreTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="revocation-unit-")
        self.store = RevocationStore(self.tmp)
        self.file = Path(self.tmp) / "revocations.json"

    def _entries_on_disk(self) -> list[dict]:
        return json.loads(self.file.read_text(encoding="utf-8"))["revocations"]

    def test_01_revoke_persists_and_queries(self):
        entry, created = self.store.revoke(1234, reason="采集器证书疑似泄露")
        self.assertTrue(created)
        self.assertEqual(entry["serial_number"], "1234")
        self.assertEqual(entry["serial_hex"], hex(1234))
        self.assertEqual(entry["reason"], "采集器证书疑似泄露")
        self.assertTrue(self.store.is_revoked(1234))
        self.assertFalse(self.store.is_revoked(4321))
        # 磁盘内容完整可解析
        entries = self._entries_on_disk()
        self.assertEqual(len(entries), 1)
        self.assertEqual(entries[0]["serial_number"], "1234")

    def test_02_duplicate_revoke_is_idempotent(self):
        first, created1 = self.store.revoke(777, reason="第一次")
        second, created2 = self.store.revoke(777, reason="重复提交")
        self.assertTrue(created1)
        self.assertFalse(created2)
        # 保留首次记录（时间戳与原因不被覆盖）
        self.assertEqual(first, second)
        self.assertEqual(second["reason"], "第一次")
        self.assertEqual(len(self._entries_on_disk()), 1)

    def test_03_restart_keeps_revocations(self):
        self.store.revoke(1001)
        self.store.revoke(1002)
        # 模拟进程重启：全新实例读同一目录
        reopened = RevocationStore(self.tmp)
        self.assertTrue(reopened.is_revoked(1001))
        self.assertTrue(reopened.is_revoked(1002))
        self.assertFalse(reopened.is_revoked(1003))
        self.assertEqual(len(reopened.list_entries()), 2)

    def test_04_concurrent_revokes_no_lost_updates(self):
        n = 8
        start = threading.Barrier(n)
        results: list[tuple[dict, bool]] = []
        errors: list[Exception] = []

        def worker(serial: int):
            start.wait()
            try:
                results.append(self.store.revoke(serial))
            except Exception as exc:  # noqa: BLE001
                errors.append(exc)

        threads = [threading.Thread(target=worker, args=(5000 + i,)) for i in range(n)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()

        self.assertEqual(errors, [])
        self.assertEqual(len(results), n)
        self.assertTrue(all(created for _, created in results))
        serials = {int(e["serial_number"]) for e in self._entries_on_disk()}
        self.assertEqual(serials, {5000 + i for i in range(n)})
        # 文件始终是合法 JSON（无撕裂写）
        self.assertEqual(len(self.store.list_entries()), n)

    def test_05_concurrent_same_serial_single_entry(self):
        n = 6
        start = threading.Barrier(n)
        created_flags: list[bool] = []

        def worker():
            start.wait()
            _, created = self.store.revoke(9001)
            created_flags.append(created)

        threads = [threading.Thread(target=worker) for _ in range(n)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        self.assertEqual(created_flags.count(True), 1)
        self.assertEqual(created_flags.count(False), n - 1)
        self.assertEqual(len(self._entries_on_disk()), 1)

    def test_06_write_failure_preserves_previous_state(self):
        self.store.revoke(111, reason="已有记录")
        before_raw = self.file.read_bytes()

        # 模拟落盘失败：os.replace 抛错（如磁盘满）
        with mock.patch("app.revocation.os.replace", side_effect=OSError("磁盘满")):
            with self.assertRaises(OSError):
                self.store.revoke(222)

        # 旧文件逐字节保持完整，此前吊销记录照常生效
        self.assertEqual(self.file.read_bytes(), before_raw)
        self.assertTrue(self.store.is_revoked(111))
        self.assertFalse(self.store.is_revoked(222))
        # 无临时文件残留
        leftovers = [p.name for p in Path(self.tmp).glob(".revocations.json.*")]
        self.assertEqual(leftovers, [])
        # 故障解除后可以继续写
        entry, created = self.store.revoke(222)
        self.assertTrue(created)
        self.assertTrue(self.store.is_revoked(222))
        self.assertEqual(len(self._entries_on_disk()), 2)

    def test_07_corrupt_file_blocks_writes_but_keeps_last_known_reads(self):
        self.store.revoke(333)
        # 先让缓存加载到已知良好快照
        self.assertTrue(self.store.is_revoked(333))
        # 人为写坏文件
        self.file.write_text("{ not json !!!", encoding="utf-8")

        # 读路径：保留上一份已知良好快照，已吊销记录不丢
        self.assertTrue(self.store.is_revoked(333))
        self.assertFalse(self.store.is_revoked(444))
        # 管理面展示与写入：明确报错，绝不基于损坏状态覆盖
        with self.assertRaises(RevocationError):
            self.store.list_entries()
        with self.assertRaises(RevocationError):
            self.store.revoke(444)
        # 损坏文件原样保留（未被“修复性”覆盖）
        self.assertEqual(self.file.read_text(encoding="utf-8"), "{ not json !!!")

    def test_08_missing_file_means_empty(self):
        self.assertFalse(self.store.is_revoked(1))
        self.assertEqual(self.store.list_entries(), [])
        self.assertIsNone(self.store.find_entry(1))

    def test_09_find_entry_and_hex_serial(self):
        self.store.revoke(0xABCD)
        entry = self.store.find_entry(0xABCD)
        self.assertIsNotNone(entry)
        self.assertEqual(entry["serial_hex"], "0xabcd")
        self.assertIsNone(self.store.find_entry(0xABCE))

    def test_10_invalid_serial_rejected(self):
        for bad in (0, -5):
            with self.assertRaises(ValueError):
                self.store.revoke(bad)


if __name__ == "__main__":
    unittest.main(verbosity=2)
