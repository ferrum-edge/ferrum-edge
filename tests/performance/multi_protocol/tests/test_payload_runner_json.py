"""Payload runner: `--json` prints one JSON document on stdout.

A caller that captures stdout must be able to parse all of it, so tables,
progress and cleanup messages belong on stderr in that mode. These tests run
the whole runner from a copied tree in which the binaries, `lsof`, `curl` and
`envoy` are stubs, so no gateway, backend or network is needed.

Lives in this directory because the Benchmark Harness Tests lane discovers
Python tests here (the payload package has no Python lane of its own).
"""

import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

PAYLOAD_DIR = Path(__file__).resolve().parents[2] / "payload_size"
BASH = shutil.which("bash") or "/bin/bash"
BANNER = "Payload Size Performance Test Suite"

REPORT = {
    "total_requests": 5,
    "total_errors": 0,
    "rps": 100.0,
    "p50_us": 10,
    "p99_us": 20,
    "throughput_mbps": 1.5,
    "valid": True,
    "invalid_reasons": [],
}


class JsonDocumentTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.payload_dir = self.root / "tests" / "performance" / "payload_size"
        self.payload_dir.mkdir(parents=True)
        for name in ("run_payload_test.sh", "payload_report.py"):
            shutil.copy(PAYLOAD_DIR / name, self.payload_dir / name)
        shutil.copytree(PAYLOAD_DIR / "configs", self.payload_dir / "configs")
        self.results_dir = self.root / "results"
        self.bin_dir = self.root / "bin"
        self.stub(self.root / "target" / "release" / "ferrum-edge", "exec sleep 60")
        self.stub(self.payload_dir / "target" / "release" / "payload_backend", "exec sleep 60")
        self.stub_bench(f"echo '{json.dumps(REPORT)}'")
        # No port is in use, and every health endpoint answers at once.
        self.stub(self.bin_dir / "lsof", "exit 1")
        self.stub(self.bin_dir / "curl", "exit 0")
        self.stub(
            self.bin_dir / "envoy",
            'if [ "$1" = "--version" ]; then echo "envoy version: 1.37.1"; exit 0; fi\nexec sleep 60',
        )

    def stub(self, path, body):
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(f"#!/bin/sh\n{body}\n")
        path.chmod(0o755)

    def stub_bench(self, body):
        self.stub(self.payload_dir / "target" / "release" / "payload_bench", body)

    def run_payload(self, *args):
        env = {k: v for k, v in os.environ.items() if not k.startswith("FERRUM_")}
        env["PATH"] = f"{self.bin_dir}{os.pathsep}{env['PATH']}"
        return subprocess.run(
            [BASH, str(self.payload_dir / "run_payload_test.sh"), *args, "--skip-build",
             "--results-dir", str(self.results_dir)],
            capture_output=True,
            encoding="utf-8",
            env=env,
            cwd=self.root,
            timeout=120,
        )

    def legs(self, proc):
        # json.loads rejects anything before or after the one document.
        document = json.loads(proc.stdout)
        self.assertEqual(list(document), ["results"])
        return [
            (entry["content_type"], entry["protocol"], entry["size"], entry["leg"])
            for entry in document["results"]
        ]

    def test_stdout_is_one_document_and_tables_go_to_stderr(self):
        proc = self.run_payload("json", "--json", "--sizes", "10kb,50kb")
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertEqual(
            self.legs(proc),
            [
                ("json", "HTTP/1.1", "10kb", "gateway"),
                ("json", "HTTP/1.1", "10kb", "direct"),
                ("json", "HTTP/1.1", "50kb", "gateway"),
                ("json", "HTTP/1.1", "50kb", "direct"),
            ],
        )
        for entry in json.loads(proc.stdout)["results"]:
            self.assertEqual(entry["report"], REPORT)
        self.assertIn(BANNER, proc.stderr)
        self.assertIn("All tests complete", proc.stderr)
        # The per-leg files are written in either mode.
        self.assertTrue((self.results_dir / "json_10kb_gateway.json").is_file())

    def test_without_the_flag_tables_stay_on_stdout(self):
        proc = self.run_payload("json", "--sizes", "10kb", "--skip-direct")
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn(BANNER, proc.stdout)
        self.assertNotIn('{"results"', proc.stdout)
        self.assertTrue((self.results_dir / "json_10kb_gateway.json").is_file())

    def test_envoy_comparison_records_both_gateways(self):
        proc = self.run_payload("json:http2", "--json", "--envoy", "--sizes", "10kb")
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertEqual(
            self.legs(proc),
            [("json", "HTTP/2", "10kb", "ferrum"), ("json", "HTTP/2", "10kb", "envoy")],
        )

    def test_sizes_do_not_apply_to_tcp(self):
        proc = self.run_payload("tcp", "--json", "--sizes", "5mb", "--skip-direct")
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertEqual(
            self.legs(proc),
            [("tcp", "TCP", size, "gateway") for size in ("10kb", "50kb", "100kb", "1mb")],
        )

    def test_a_missing_measurement_still_prints_the_document(self):
        self.stub_bench("exit 1")
        proc = self.run_payload("json", "--json", "--sizes", "10kb", "--skip-direct")
        self.assertEqual(proc.returncode, 1, proc.stdout + proc.stderr)
        self.assertEqual(self.legs(proc), [("json", "HTTP/1.1", "10kb", "gateway")])
        report = json.loads(proc.stdout)["results"][0]["report"]
        self.assertFalse(report["valid"])
        self.assertIn("produced no samples", proc.stderr)


if __name__ == "__main__":
    sys.exit(unittest.main())
