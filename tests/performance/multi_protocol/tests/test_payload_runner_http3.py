"""Payload runner: HTTP/3 rows start a QUIC listener, and no-sample rows fail (#7617).

`run_payload_test.sh json:http3` started the gateway without
`FERRUM_ENABLE_HTTP3`, so the disabled-by-default QUIC listener never came up,
every gateway request failed, the row printed `0 INVALID`, and the script still
exited 0. These tests run the runner's own shell functions (extracted
verbatim) with stubbed processes, so no gateway or backend is needed.

Lives in this directory because the Benchmark Harness Tests lane discovers
Python tests here (the payload package has no Python lane of its own).
"""

import json
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import textwrap
import unittest
from pathlib import Path

RUNNER = Path(__file__).resolve().parents[2] / "payload_size" / "run_payload_test.sh"
BASH = shutil.which("bash") or "/bin/bash"


def functions(*names):
    text = RUNNER.read_text()
    bodies = []
    for name in names:
        match = re.search(rf"^{name}\(\) \{{\n.*?^\}}$", text, re.DOTALL | re.MULTILINE)
        if match is None:
            raise AssertionError(f"{name}() not found in run_payload_test.sh")
        bodies.append(match.group(0))
    return "\n".join(bodies)


def run_bash(script, env_extra=None, cwd=None):
    env = {k: v for k, v in os.environ.items() if not k.startswith("FERRUM_")}
    env.update(env_extra or {})
    return subprocess.run(
        [BASH, "-c", "set -euo pipefail\n" + script],
        capture_output=True,
        text=True,
        env=env,
        cwd=cwd,
        timeout=60,
    )


class Http3ListenerEnablementTests(unittest.TestCase):
    def setUp(self):
        # start_gateway launches ../../../target/release/ferrum-edge relative to
        # SCRIPT_DIR; put a stub there that records the env it was given.
        self.tmp = tempfile.TemporaryDirectory()
        root = Path(self.tmp.name)
        self.script_dir = root / "tests" / "performance" / "payload_size"
        self.script_dir.mkdir(parents=True)
        gateway = root / "target" / "release" / "ferrum-edge"
        gateway.parent.mkdir(parents=True)
        self.record = root / "gateway_env.txt"
        gateway.write_text(f'#!/bin/sh\necho "$1 http3=${{FERRUM_ENABLE_HTTP3:-unset}}" >> "{self.record}"\n')
        gateway.chmod(gateway.stat().st_mode | stat.S_IXUSR)

    def tearDown(self):
        self.tmp.cleanup()

    def start(self, config, inherited=None):
        script = textwrap.dedent(
            f"""
            SCRIPT_DIR="{self.script_dir}"
            CONFIGS_DIR="$SCRIPT_DIR/configs"
            GATEWAY_PID=""
            wait_for_health() {{ :; }}
            wait_for_udp_listener() {{ echo "udp-ready-check $2"; }}
            """
        ) + functions("get_config_and_flags", "start_gateway") + textwrap.dedent(
            f"""
            IFS='|' read -r config _ <<< "$(get_config_and_flags "{config}")"
            start_gateway "$config"
            wait "$GATEWAY_PID"
            """
        )
        env = {"FERRUM_ENABLE_HTTP3": inherited} if inherited is not None else {}
        proc = run_bash(script, env)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        recorded = self.record.read_text().splitlines()
        self.record.unlink()
        return recorded, proc.stdout

    def test_http3_rows_enable_the_quic_listener_without_the_parent_flag(self):
        for spec in ("json:http3", "octet-stream:http3"):
            with self.subTest(spec=spec):
                recorded, stdout = self.start(spec)
                self.assertEqual(recorded, ["run http3=true"])
                self.assertIn("udp-ready-check 8443", stdout)

    def test_other_rows_pin_http3_off_even_when_inherited(self):
        for spec in ("json", "json:http2", "grpc", "udp"):
            with self.subTest(spec=spec):
                recorded, stdout = self.start(spec, inherited="true")
                self.assertEqual(recorded, ["run http3=false"])
                self.assertNotIn("udp-ready-check", stdout)

    def test_udp_readiness_requires_the_gateway_process_socket(self):
        if shutil.which("lsof") is None:
            self.skipTest("lsof not installed")
        # A live process that holds no UDP socket on the port must not pass.
        script = functions("wait_for_udp_listener").replace("seq 1 20", "seq 1 2") + textwrap.dedent(
            """
            sleep 30 & holder=$!
            rc=0; wait_for_udp_listener "$holder" 8443 "Gateway HTTP/3 (QUIC)" || rc=$?
            kill "$holder"
            exit "$rc"
            """
        )
        proc = run_bash(script)
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("not listening on UDP port 8443", proc.stdout)


class UdpReadinessTests(unittest.TestCase):
    """The real lsof predicate, against a real UDP socket."""

    def setUp(self):
        if shutil.which("lsof") is None:
            self.skipTest("lsof not installed")
        self.holder = subprocess.Popen(
            [sys.executable, "-c", "import socket, sys, time\n"
             "s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)\n"
             "s.bind(('127.0.0.1', 0)); print(s.getsockname()[1], flush=True)\n"
             "time.sleep(60)\n"],
            stdout=subprocess.PIPE,
            text=True,
        )
        self.port = int(self.holder.stdout.readline())

    def tearDown(self):
        self.holder.kill()
        self.holder.wait()
        self.holder.stdout.close()

    def wait_for(self, pid):
        script = functions("wait_for_udp_listener").replace("seq 1 20", "seq 1 2") + (
            f'\nwait_for_udp_listener {pid} {self.port} "Gateway HTTP/3 (QUIC)"\n'
        )
        return run_bash(script)

    def test_accepts_the_process_that_holds_the_socket(self):
        proc = self.wait_for(self.holder.pid)
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)

    def test_rejects_a_socket_held_by_another_process(self):
        other = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)"])
        try:
            proc = self.wait_for(other.pid)
        finally:
            other.kill()
            other.wait()
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn(f"not listening on UDP port {self.port}", proc.stdout)


class MissingSampleTests(unittest.TestCase):
    PLACEHOLDER = '{"rps":0,"p50_us":0,"p99_us":0,"throughput_mbps":0,"total_errors":0,"valid":false,"invalid_reasons":["payload_bench produced no report"]}'
    NO_REQUESTS = json.dumps({"total_requests": 0, "total_errors": 40, "valid": False, "invalid_reasons": ["no request completed"]})
    MEASURED = json.dumps({"total_requests": 19804, "total_errors": 0, "valid": True, "invalid_reasons": []})

    def main_with(self, results):
        stubs = textwrap.dedent(
            """
            MISSING_MEASUREMENTS=()
            ENVOY_MODE=false
            JSON_OUTPUT=false
            DURATION=3; CONCURRENCY=2; SIZES=10kb; TCP_SIZES=10kb; UDP_SIZES=64
            check_ports_available() { :; }
            build_all() { :; }
            start_backend() { :; }
            run_standard_test() {
                local i=0
                for r in "${RESULTS[@]}"; do
                    i=$((i + 1))
                    note_missing_samples "json:http3 10kb leg$i" "$r"
                done
            }
            """
        )
        assignments = "RESULTS=(" + " ".join("'" + r + "'" for r in results) + ")\n"
        with tempfile.TemporaryDirectory() as results_dir:
            return run_bash(
                f'RESULTS_DIR="{results_dir}"\n' + assignments + stubs
                + functions("bench_has_samples", "note_missing_samples", "main") + "\nmain\n"
            )

    def test_missing_measurements_fail_the_suite_after_reporting(self):
        proc = self.main_with([self.MEASURED, self.PLACEHOLDER, self.NO_REQUESTS])
        self.assertEqual(proc.returncode, 1, proc.stdout + proc.stderr)
        self.assertIn("2 selected measurement(s) produced no samples", proc.stdout)
        self.assertIn("json:http3 10kb leg2", proc.stdout)
        self.assertIn("json:http3 10kb leg3", proc.stdout)
        self.assertNotIn("leg1", proc.stdout)

    def test_measured_rows_succeed(self):
        proc = self.main_with([self.MEASURED, self.MEASURED])
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn("All tests complete", proc.stdout)

    def test_standard_mode_saves_both_legs_and_flags_a_failed_direct_leg(self):
        # A gateway leg with samples and a direct leg with none: the run fails
        # and the direct leg's report, with its reasons, is on disk.
        script = textwrap.dedent(
            f"""
            MISSING_MEASUREMENTS=()
            JSON_OUTPUT=false
            SKIP_DIRECT=false
            CONTENT_TYPES="json:http3"
            SIZE_ARRAY=(10kb); TCP_SIZE_ARRAY=(10kb); UDP_SIZE_ARRAY=(64)
            start_gateway() {{ :; }}
            stop_gateway() {{ :; }}
            get_ct_display() {{ echo "$1"; }}
            get_tier() {{ echo "Tier 1"; }}
            print_table_header() {{ :; }}
            print_table_row() {{ :; }}
            print_table_footer() {{ :; }}
            format_rps() {{ echo "$1"; }}
            format_latency_us() {{ echo "$1"; }}
            format_throughput() {{ echo "$1"; }}
            direct_overhead() {{ echo "N/A"; }}
            run_bench() {{
                case "$3" in
                    *:8443/*) echo '{self.MEASURED}' ;;
                    *) echo '{self.NO_REQUESTS}' ;;
                esac
            }}
            """
        ) + functions(
            "get_config_and_flags", "get_sizes_for_ct", "extract_json_field", "bench_valid",
            "bench_has_samples", "note_missing_samples", "record_report", "run_standard_test",
        ) + '\nrun_standard_test\nprintf "missing=%s\\n" "${MISSING_MEASUREMENTS[@]}"\n'
        with tempfile.TemporaryDirectory() as results_dir:
            proc = run_bash(f'RESULTS_DIR="{results_dir}"\n' + script)
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            self.assertEqual(re.findall(r"^missing=(.*)$", proc.stdout, re.MULTILINE), ["json:http3 10kb direct"])
            saved = sorted(os.listdir(results_dir))
            self.assertEqual(saved, ["json_http3_10kb_direct.json", "json_http3_10kb_gateway.json"])
            direct = json.loads(Path(results_dir, "json_http3_10kb_direct.json").read_text())
            self.assertEqual(direct["invalid_reasons"], ["no request completed"])

    def test_every_measured_leg_is_checked(self):
        text = RUNNER.read_text()
        for leg in ("gw_result", "direct_result", "fe_result", "ev_result"):
            with self.subTest(leg=leg):
                self.assertRegex(
                    text,
                    rf'{leg}=\$\(run_bench [^\n]*\)\n\s+note_missing_samples "[^"]+" "\${leg}"',
                )


if __name__ == "__main__":
    sys.exit(unittest.main())
