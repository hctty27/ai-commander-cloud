import json
import subprocess
import unittest
from pathlib import Path
from unittest.mock import patch

from ci_debug_libtest import TESTS, has_test, run_test, select_harness


class DebugLibtestTests(unittest.TestCase):
    def artifact(self, **fields):
        value = {
            "reason": "compiler-artifact",
            "target": {"name": "ai_commander_cloud", "kind": ["lib"]},
            "profile": {"test": True},
            "executable": "/tmp/exact-cloud-test",
        }
        return json.dumps(value | fields)

    def test_only_exact_library_test_harness(self):
        other = self.artifact(target={"name": "agent", "kind": ["bin"]})
        ordinary = self.artifact(profile={"test": False})
        self.assertEqual(select_harness([other, ordinary, self.artifact()]),
                         Path("/tmp/exact-cloud-test"))
        for candidates in ([other], [self.artifact(), self.artifact()]):
            with self.assertRaises(ValueError):
                select_harness(candidates)

    def test_empty_or_inexact_filter_cannot_pass(self):
        name = sorted(TESTS)[0]
        self.assertFalse(has_test("0 tests, 0 benchmarks", name))
        self.assertFalse(has_test(name + "_wrong: test\n", name))
        self.assertTrue(has_test(name + ": test\n\n1 test, 0 benchmarks", name))
        with patch("ci_debug_libtest.checked_binary", return_value="/tmp/test"), \
                patch("ci_debug_libtest.subprocess.check_output", return_value="0 tests, 0 benchmarks"), \
                patch("ci_debug_libtest.subprocess.run") as run:
            with self.assertRaises(ValueError):
                run_test(name)
            run.assert_not_called()

    def test_ignored_test_runs_and_failure_is_not_hidden(self):
        name = sorted(TESTS)[0]
        args = ["/tmp/test", name, "--ignored", "--exact"]
        with patch("ci_debug_libtest.checked_binary", return_value="/tmp/test"), \
                patch("ci_debug_libtest.subprocess.check_output", return_value=name + ": test\n") as list_test, \
                patch("ci_debug_libtest.subprocess.run") as run:
            run_test(name)
            list_test.assert_called_once_with(args + ["--list"], text=True)
            run.assert_called_once_with(args + ["--nocapture"], check=True)
            run.side_effect = subprocess.CalledProcessError(1, args)
            with self.assertRaises(subprocess.CalledProcessError):
                run_test(name)
        with self.assertRaises(ValueError):
            run_test("arbitrary_test")


if __name__ == "__main__":
    unittest.main()
