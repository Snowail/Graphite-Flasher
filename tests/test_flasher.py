import hashlib
import json
from pathlib import Path
import tempfile
import unittest
from flasher import RecoveryClient, FlasherError, ProtocolUnavailable, Transport, verify_backup


class Fake:
    def __init__(self, truncated=False, duplicate=False):
        self.payload = {("mtd", "nand"): b"A" * 512,
                        ("ubi", "bosa"): b"B" * 32, ("ubi", "ri"): b"C" * 16}
        self.truncated = truncated
        self.duplicate = duplicate
        self.task = 0
        self.current = None

    def request(self, path, payload=None, limit=None):
        if path == "/api/v1/capabilities":
            raise ProtocolUnavailable("not supported")
        if path == "/api/device":
            result = {"model": "Nokia XG-040G-MD", "version": "U-Boot 2026.07",
                      "flash_bytes": 512, "board_data": [
                          {"kind": "ubi", "target": "bosa", "size": 32},
                          {"kind": "ubi", "target": "ri", "size": 16}]}
        elif path == "/api/storage":
            entries = [{"kind": k, "name": n, "size": len(b), "whole": k == "mtd"}
                       for (k, n), b in self.payload.items()]
            result = {"targets": entries + (entries[:1] if self.duplicate else [])}
        elif path == "/api/task":
            if payload is not None:
                assert payload["operation"] == "backup"
                self.task += 1
                self.current = self.payload[(payload["kind"], payload["target"])]
                return json.dumps({"id": self.task}).encode()
            if self.current is None:
                result = {"id": self.task, "busy": False, "state": "idle", "code": 0}
            else:
                result = {"id": self.task, "busy": True, "state": "done", "code": 0,
                          "download_id": self.task, "download_size": len(self.current)}
        elif path.startswith("/api/download/"):
            _, _, _, task, offset, length = path.split("/")
            assert int(task) == self.task
            data = self.current[int(offset):int(offset) + int(length)]
            self.current = None
            return data[:-1] if self.truncated else data
        else:
            raise AssertionError(path)
        return json.dumps(result).encode()


class Tests(unittest.TestCase):
    def test_complete_and_tamper(self):
        with tempfile.TemporaryDirectory() as tmp:
            folder = RecoveryClient("192.168.0.1", Fake()).backup(tmp)
            meta = verify_backup(folder)
            self.assertEqual(len(meta["files"]), 3)
            self.assertFalse(meta["restore_allowed"])
            p = folder / "ubi-ri.bin"
            p.write_bytes(b"X" * 16)
            with self.assertRaises(FlasherError):
                verify_backup(folder)

    def test_truncated_no_manifest(self):
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(FlasherError):
                RecoveryClient("192.168.0.1", Fake(truncated=True)).backup(tmp)
            self.assertFalse(list(Path(tmp).glob("*/manifest.json")))

    def test_duplicate_catalog(self):
        with self.assertRaises(FlasherError):
            RecoveryClient("192.168.0.1", Fake(duplicate=True)).inspect()

    def test_untrusted_address(self):
        for address in ("127.0.0.1", "8.8.8.8", "http://192.168.0.1", "router.lan"):
            with self.assertRaises(FlasherError):
                Transport(address)


if __name__ == "__main__":
    unittest.main()
