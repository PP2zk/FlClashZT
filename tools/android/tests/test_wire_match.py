import pathlib
import sys
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
from wire_match import match, wire_tag


class PairTest(unittest.TestCase):
    def test_direction_and_missing_capture(self):
        tag = wire_tag(bytes.fromhex("0123456789abcdef") + bytes(20))
        self.assertEqual(tag, "809ce77f946f")  # same vector as the Go writer
        report = {"pathEvents": [
            dict(trace=2, ageMs=5, wire=dict(kind="control", result=result, tag=tag))
            for result in ("submitted", "received", "failed")
        ]}
        samples = [dict(incoming=True, t=100, tag=tag), dict(incoming=False, t=200, tag=tag)]
        self.assertEqual([r["pcTimesMs"] for r in match(report, samples)], [[100], [200]])
        self.assertEqual([r["pcTimesMs"] for r in match(report, [])], [[], []])
        with self.assertRaises(ValueError):
            wire_tag(bytes(7))
