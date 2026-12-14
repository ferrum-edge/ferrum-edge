"""Payload runner report arithmetic does not depend on `bc` (#7615).

`run_payload_test.sh` used `bc` for the Envoy winner, the direct-baseline
overhead and latency units, discarding its errors. Without `bc` every
comparison evaluated false: unequal valid runs printed `TIE 0.0%`, latencies
above 1 ms printed `0.00ms`, and the script still exited 0. The arithmetic now
lives in `payload_report.py`; these tests drive it directly and through the
runner's own shell wrappers with and without `bc` on PATH.

Lives in this directory because the Benchmark Harness Tests lane discovers
Python tests here (the payload package has no Python lane of its own).
"""

import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

PAYLOAD_DIR = Path(__file__).resolve().parents[2] / "payload_size"
RUNNER = PAYLOAD_DIR / "run_payload_test.sh"
sys.path.insert(0, str(PAYLOAD_DIR))

import payload_report  # noqa: E402

# The runner's arithmetic wrappers, extracted verbatim so the shell layer is
# exercised as shipped.
_WRAPPERS = ("format_latency_us", "direct_overhead", "compare_rps")


def shell_wrappers():
    text = RUNNER.read_text()
    bodies = []
    for name in _WRAPPERS:
        match = re.search(rf"^{name}\(\) \{{\n.*?^\}}$", text, re.DOTALL | re.MULTILINE)
        if match is None:
            raise AssertionError(f"{name}() not found in run_payload_test.sh")
        bodies.append(match.group(0))
    return "\n".join(bodies)


class ReportArithmeticTests(unittest.TestCase):
    def test_unequal_runs_name_a_winner(self):
        # The issue's 1 MB row: 1,158 vs 1,243 RPS was reported as a TIE.
        self.assertEqual(payload_report.compare("1158", "1243"), ("ENVOY", "-7.3%"))
        self.assertEqual(payload_report.compare("1243", "1158"), ("FERRUM", "+7.3%"))
        self.assertEqual(payload_report.compare("15657.4", "15263.9"), ("FERRUM", "+2.6%"))

    def test_tie_only_for_equal_throughput(self):
        self.assertEqual(payload_report.compare("1200", "1200.0"), ("TIE", "0.0%"))
        self.assertNotEqual(payload_report.compare("1200", "1200.5")[0], "TIE")

    def test_zero_denominator_has_no_percentage(self):
        self.assertEqual(payload_report.compare("10", "0"), ("FERRUM", "N/A"))
        self.assertEqual(payload_report.compare("0", "10"), ("ENVOY", "N/A"))
        self.assertEqual(payload_report.direct_overhead("0", "10"), "N/A")

    def test_latency_units_above_one_millisecond(self):
        self.assertEqual(payload_report.format_latency_us("1544"), "1.54ms")
        self.assertEqual(payload_report.format_latency_us("4027.0"), "4.03ms")
        self.assertEqual(payload_report.format_latency_us("2500000"), "2.50s")
        self.assertEqual(payload_report.format_latency_us("999"), "999us")
        self.assertEqual(payload_report.format_latency_us("0"), "0us")

    def test_direct_overhead(self):
        self.assertEqual(payload_report.direct_overhead("2000", "1500"), "25.0%")
        self.assertEqual(payload_report.direct_overhead("2000", "2100"), "-5.0%")

    def test_malformed_values_are_errors(self):
        for bad in ("", "None", "nan", "inf", "-1", "12abc"):
            with self.subTest(value=bad):
                with self.assertRaises(ValueError):
                    payload_report.compare(bad, "1")
                with self.assertRaises(ValueError):
                    payload_report.format_latency_us(bad)


class RunnerWrapperTests(unittest.TestCase):
    """Run the runner's shell wrappers with a PATH that does or does not hold bc."""

    def run_wrappers(self, script, with_bc):
        with tempfile.TemporaryDirectory() as bindir:
            tools = ["python3"] + (["bc"] if with_bc else [])
            for tool in tools:
                found = sys.executable if tool == "python3" else shutil.which(tool)
                if found is None:
                    self.skipTest(f"{tool} not installed")
                os.symlink(found, os.path.join(bindir, tool))
            env = {"PATH": bindir, "REPORT_PY": str(PAYLOAD_DIR / "payload_report.py")}
            return subprocess.run(
                [shutil.which("bash") or "/bin/bash", "-c", "set -euo pipefail\n" + shell_wrappers() + "\n" + script],
                capture_output=True,
                text=True,
                env=env,
                timeout=30,
            )

    def test_runner_does_not_invoke_bc(self):
        code = "\n".join(line for line in RUNNER.read_text().splitlines() if not line.lstrip().startswith("#"))
        self.assertNotRegex(code, r"\bbc\b")

    def test_wrappers_without_and_with_bc(self):
        script = (
            'compare_rps 1158 1243; compare_rps 1243 1158; compare_rps 900 900\n'
            'format_latency_us 1544; format_latency_us 4027; direct_overhead 2000 1500\n'
        )
        expected = ["ENVOY|-7.3%", "FERRUM|+7.3%", "TIE|0.0%", "1.54ms", "4.03ms", "25.0%"]
        for with_bc in (False, True):
            with self.subTest(with_bc=with_bc):
                proc = self.run_wrappers(script, with_bc)
                self.assertEqual(proc.returncode, 0, proc.stderr)
                self.assertEqual(proc.stdout.split(), expected)
                self.assertEqual(proc.stderr, "")

    def test_wrapper_failure_stops_the_runner(self):
        proc = self.run_wrappers('x=$(compare_rps "" 10)\necho "reached $x"\n', with_bc=False)
        self.assertNotEqual(proc.returncode, 0)
        self.assertNotIn("reached", proc.stdout)
        self.assertIn("payload_report.py compare", proc.stderr)


if __name__ == "__main__":
    unittest.main()
