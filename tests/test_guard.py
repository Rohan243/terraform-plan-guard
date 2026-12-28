"""python3 -m unittest discover tests"""
import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import attack_path
import plan_guard

EXAMPLES = ROOT / "examples"


def read(name):
    return json.loads((EXAMPLES / name).read_text(encoding="utf-8"))


class PlanGuard(unittest.TestCase):
    def test_safe_example_is_approved(self):
        self.assertFalse(any(plan_guard.ask(read("safe.json"))))

    def test_risky_example_fails_question_4_only(self):
        self.assertEqual([bool(a) for a in plan_guard.ask(read("risky.json"))], [False, False, False, True, False])

    def test_every_mistake_is_caught_by_its_own_question(self):
        files = sorted((EXAMPLES / "mistakes").glob("*.json"))
        self.assertEqual(len(files), 5)
        for number, file in enumerate(files):
            with self.subTest(file.name):
                answers = plan_guard.ask(json.loads(file.read_text(encoding="utf-8")))
                self.assertEqual([bool(a) for a in answers], [i == number for i in range(5)])

    def test_unreadable_or_empty_plans_are_never_approved(self):
        for text in ("", "[]", "{}", '{"resource_changes": []}'):
            with self.subTest(text), tempfile.TemporaryDirectory() as folder:
                file = Path(folder) / "plan.json"
                file.write_text(text, encoding="utf-8")
                self.assertEqual(plan_guard.main([str(file)]), 1)


class AttackPath(unittest.TestCase):
    def test_risky_role_opens_everything(self):
        steps, targets = attack_path.best_path(attack_path.Account(read("risky.json")))
        self.assertEqual(sum(targets), 4)
        self.assertEqual([s.call for s in steps], ["iam:PutRolePolicy", "iam:UpdateAssumeRolePolicy", "sts:AssumeRole"])

    def test_the_boundary_stops_the_thief(self):
        self.assertEqual(sum(attack_path.best_path(attack_path.Account(read("safe.json")))[1]), 0)


if __name__ == "__main__":
    unittest.main()
