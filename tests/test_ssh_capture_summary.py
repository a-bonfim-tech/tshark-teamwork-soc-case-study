"""Privacy and bounds tests for physical SSH PCAP summary parser."""
import importlib.util
import json
import unittest
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[1] / "lab" / "summarize_ssh_capture.py"
SPEC = importlib.util.spec_from_file_location("ssh_summary", SCRIPT)
mod = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(mod)


class TestSSHTransportSummary(unittest.TestCase):
    def test_bounded_flags_and_relative_timing(self):
        rows = "0.001000\t1\t0\t0\t0\n0.021000\t1\t1\t0\t0\n0.031000\t0\t1\t1\t0\n"
        data = mod.parse_tshark_rows(rows)
        self.assertEqual(data["tcp_frames"], 3)
        self.assertEqual(data["tcp_flags_set_count"]["syn"], 2)
        self.assertEqual(data["tcp_flags_set_count"]["ack"], 2)
        self.assertEqual(data["tcp_flags_set_count"]["fin"], 1)
        self.assertEqual(data["relative_span_seconds"], "0.030000")
        serialized = json.dumps(data)
        for forbidden in ("ip.src", "ip.dst", "192.168", "client_port", "username", "password"):
            self.assertNotIn(forbidden, serialized)

    def test_boolean_tshark_flags_from_physical_capture(self):
        rows = ("0.000000000\\tTrue\\tFalse\\tFalse\\tFalse\\n"
                "0.000136000\\tTrue\\tTrue\\tFalse\\tFalse\\n"
                "0.003585000\\tFalse\\tTrue\\tFalse\\tFalse\\n")
        data = mod.parse_tshark_rows(rows)
        self.assertEqual(data["tcp_flags_set_count"], {"syn": 2, "ack": 2, "fin": 0, "reset": 0})
        self.assertEqual(data["relative_span_seconds"], "0.003585000")

    def test_no_rows_rejected(self):
        with self.assertRaises(ValueError):
            mod.parse_tshark_rows("")

    def test_extra_columns_rejected(self):
        with self.assertRaises(ValueError):
            mod.parse_tshark_rows("0.001\t1\t0\t0\t0\t192.0.2.1")

    def test_more_than_150_rejected(self):
        with self.assertRaisesRegex(ValueError, "150"):
            mod.parse_tshark_rows("0.01\t0\t1\t0\t0\n" * 151)

    def test_invalid_flags_rejected(self):
        with self.assertRaises(ValueError):
            mod.parse_tshark_rows("0.1\t0x01\t0\t0\t0")


if __name__ == "__main__":
    unittest.main()
