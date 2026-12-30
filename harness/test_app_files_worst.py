"""app_files: ten megabytes of the text that costs each reader the most take time in proportion to their size (P33)."""
import time
import unittest

from harness.app_files import reading
from harness.testing_fixtures.machine_speed import allowance


class WorstTextTests(unittest.TestCase):
    """Ten megabytes of what costs each search the most."""
    MOST = 10_000_000

    def takes(self, piece, name, seconds=25.0):
        data = (piece * (self.MOST // len(piece) + 1))[:self.MOST]
        started = time.process_time()
        reading.read(data, name)
        self.assertLess(time.process_time() - started, allowance(seconds), (piece[:30], name))

    def test_scripts(self):
        for piece in ("/*", "'/", "eyJaaaaaaaa.", "-----BEGIN PRIVATE KEY-----", "https://a:b", "electron openExternal(", "password='", "= /[a"):
            with self.subTest(piece):
                self.takes(piece.encode(), "a.js")

    def test_contracts(self):
        for piece in ("contract A {", "function f(", "contract A{function f(){(", "tx.origin ", "pragma solidity 0.4", "address owner"):
            with self.subTest(piece):
                self.takes(b"pragma solidity ^0.8.1;" + piece.encode() * 100, "a.sol")

    def test_packed_forms(self):
        self.takes(b"a\0" * 50, "a.exe")
        self.takes(b"PK\x03\x04" + bytes(26), "a.zip")
        self.takes(b"<plist", "a.mobileprovision")


if __name__ == "__main__":
    unittest.main()
