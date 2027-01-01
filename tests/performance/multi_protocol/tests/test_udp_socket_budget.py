"""The hosted UDP benches raise the kernel socket buffers before any process starts.

Runs the block from ``run_gateway_protocol_bench.sh`` itself, with a stub ``sudo``.
"""

import os
import re
import subprocess
import tempfile
import unittest
from pathlib import Path

RUNNER = Path(__file__).resolve().parents[1] / "run_gateway_protocol_bench.sh"
BLOCK = re.compile(r"^UDP_SOCKET_BUDGET=\d+\n.*?^fi\n", re.S | re.M)
HOSTED = {"GITHUB_ACTIONS": "true", "RUNNER_ENVIRONMENT": "github-hosted"}


class UdpSocketBudgetTests(unittest.TestCase):
    def run_block(self, protocol, env, sudo_status=0):
        with tempfile.TemporaryDirectory() as directory:
            calls = Path(directory) / "calls"
            script = (f'set -eo pipefail\nsudo() {{ echo "$*" >> "{calls}"; return {sudo_status}; }}\n'
                      f'PROTOCOL={protocol}\nOUTPUT_DIR="{directory}"\n'
                      + BLOCK.search(RUNNER.read_text()).group(0))
            result = subprocess.run(["bash", "-c", script], capture_output=True, text=True,
                                    env={"PATH": os.environ["PATH"], **env}, check=False)
            return result, calls.read_text() if calls.exists() else ""

    def test_hosted_udp_runs_raise_every_buffer(self):
        for protocol in ("udp", "udp-dtls"):
            result, calls = self.run_block(protocol, HOSTED)
            self.assertEqual(result.returncode, 0, result.stderr)
            for key in ("rmem_max", "wmem_max", "rmem_default", "wmem_default"):
                self.assertIn(f"net.core.{key}=4194304", calls)

    def test_hosted_run_stops_when_the_buffers_cannot_be_raised(self):
        result, _ = self.run_block("udp", HOSTED, sudo_status=1)
        self.assertNotEqual(result.returncode, 0)

    def test_developer_machine_is_left_alone(self):
        result, calls = self.run_block("udp", {})
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(calls, "")
        self.assertIn("net.core.rmem_default", result.stderr)

    def test_other_protocols_are_unchanged(self):
        result, calls = self.run_block("tcp-tls", HOSTED)
        self.assertEqual((result.returncode, calls, result.stderr), (0, "", ""))

    def test_buffers_are_raised_before_the_backend_starts(self):
        text = RUNNER.read_text()
        calls = [match.start() for match in re.finditer(r"^\s*start_backend$", text, re.M)]
        self.assertTrue(calls)
        self.assertLess(BLOCK.search(text).start(), min(calls))


if __name__ == "__main__":
    unittest.main()
