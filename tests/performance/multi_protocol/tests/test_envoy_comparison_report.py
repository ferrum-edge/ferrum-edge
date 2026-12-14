"""The Envoy comparison report runs on every supported Python 3 (#7616).

`run_protocol_test.sh --envoy` measures every protocol first and only then
formats the report with an embedded Python heredoc. A construct that only
Python 3.12+ accepts (PEP 701: a backslash inside an f-string's `{...}`
expression) made the report a `SyntaxError` on Debian 12's Python 3.11, the
run exit 1, and cleanup delete every completed measurement.
"""

import ast
import json
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

RUNNER = Path(__file__).resolve().parents[1] / "run_protocol_test.sh"

_REPORT_RE = re.compile(
    r"^print_comparison_table\(\) \{\n.*?<<'PYEOF'\n(?P<body>.*?)^PYEOF$",
    re.DOTALL | re.MULTILINE,
)

# Interpreters older than 3.12 that still need to run the report.
_PRE_PEP701 = ("python3.11", "python3.10", "python3.9")


def report_source():
    match = _REPORT_RE.search(RUNNER.read_text())
    if match is None:
        raise AssertionError("print_comparison_table heredoc not found in run_protocol_test.sh")
    return match.group("body")


def backslashes_in_fstring_expressions(source):
    """Return (line, text) for each f-string expression containing a backslash.

    Python < 3.12 rejects these at compile time. Needs a 3.12+ parser to see
    them; on an older one `ast.parse` raises the SyntaxError itself.
    """
    tree = ast.parse(source)
    found = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.FormattedValue):
            continue
        parts = [node.value]
        if node.format_spec is not None:
            parts.extend(v.value for v in node.format_spec.values if isinstance(v, ast.FormattedValue))
        for part in parts:
            text = ast.get_source_segment(source, part) or ""
            if "\\" in text:
                found.append((part.lineno, text))
    return found


def write_results(results_dir, protocol):
    sample = {
        "duration_secs": 3,
        "concurrency": 4,
        "total_errors": 0,
        "p50_us": 1544,
        "p99_us": 4027,
        "latency_avg_us": 1700,
        "latency_max_us": 9000,
    }
    for prefix, rps in (("ferrum", 1158.0), ("envoy", 1243.0), ("direct", 1500.0)):
        (Path(results_dir) / f"{prefix}_{protocol}.json").write_text(json.dumps(dict(sample, rps=rps)))


class EnvoyComparisonReportTests(unittest.TestCase):
    def render(self, python):
        with tempfile.TemporaryDirectory() as results_dir:
            write_results(results_dir, "http1")
            return subprocess.run(
                [python, "-", results_dir, "http1"],
                input=report_source(),
                capture_output=True,
                text=True,
                env={"BENCH_PAYLOAD_SIZE": "64", "PYTHONIOENCODING": "utf-8"},
                timeout=30,
            )

    def assert_full_report(self, proc):
        self.assertEqual(proc.returncode, 0, proc.stderr)
        for heading in ("Through-Gateway Comparison", "Direct Backend", "Gateway Overhead vs Direct Backend"):
            self.assertIn(heading, proc.stdout)
        self.assertIn("Δ RPS", proc.stdout)
        self.assertIn("1.54ms", proc.stdout)
        self.assertEqual(len(re.findall(r"^\| http1 ", proc.stdout, re.MULTILINE)), 3, proc.stdout)

    def test_report_has_no_backslash_inside_fstring_expressions(self):
        self.assertEqual(backslashes_in_fstring_expressions(report_source()), [])

    def test_checker_flags_the_pre_312_incompatible_form(self):
        if sys.version_info < (3, 12):
            self.skipTest("the parser itself rejects the form before 3.12")
        bad = "hdr = f\"| {'\\u0394 RPS':>8} |\"\n"
        self.assertEqual(len(backslashes_in_fstring_expressions(bad)), 1)

    def test_report_renders_saved_results(self):
        self.assert_full_report(self.render(sys.executable))

    def test_report_renders_on_pre_312_python(self):
        python = next((p for p in map(shutil.which, _PRE_PEP701) if p), None)
        if python is None:
            self.skipTest("no Python older than 3.12 on PATH")
        self.assert_full_report(self.render(python))

    def test_failed_report_keeps_raw_results(self):
        text = RUNNER.read_text()
        self.assertRegex(text, r"if ! print_comparison_table \"\$\{protos\[@\]\}\"; then\n\s+KEEP_RESULTS=true")
        self.assertRegex(text, r'if \[ -n "\$RESULTS_DIR" \] && ! \$KEEP_RESULTS; then\n\s+rm -rf "\$RESULTS_DIR"')


if __name__ == "__main__":
    unittest.main()
