import json
import tempfile
import unittest
from pathlib import Path

from run import write_badge


class BadgeTest(unittest.TestCase):
    def test_case_pass_rates(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "badge.json"
            for kind, passed, total, expected, color in (
                ("behavioral", 3, 3, "100.00% (3/3)", "brightgreen"),
                ("wire", 807, 809, "99.75% (807/809)", "yellow"),
                ("wire", 0, 2, "0.00% (0/2)", "red"),
            ):
                with self.subTest(kind=kind, passed=passed):
                    write_badge({
                        "kind": kind, "passed": passed, "total": total,
                        "steps_passed": 9, "steps_total": 10,
                    }, path)
                    self.assertEqual(json.loads(path.read_text()), {
                        "schemaVersion": 1,
                        "label": "AWS " + kind.capitalize(),
                        "message": expected,
                        "color": color,
                    })

    def test_invalid_counts(self):
        for passed, total in [(0, 0), (-1, 1), (2, 1)]:
            with self.subTest(passed=passed, total=total), self.assertRaises(ValueError):
                write_badge({"kind": "wire", "passed": passed, "total": total}, None)
