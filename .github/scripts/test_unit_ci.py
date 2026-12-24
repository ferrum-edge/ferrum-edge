#!/usr/bin/env python3
"""ACME target/selection and swap setup regressions, executed by verify_required_ci in CI."""

from __future__ import annotations

import io
import os
import re
import subprocess
import tempfile
import tomllib
import unittest
from pathlib import Path
from unittest.mock import patch

from run_unit_ci import (
    MINIMUM_PASSED, REQUIRED_TESTS, UNIT_SHARD_MINIMUM_PASSED, compiler_identity, main,
    minimum_passed, proc_metrics, validate_output, validate_usage,
)


# The Unit Tests job is a four-shard matrix; the shard's targets arrive through
# job-level `UNIT_PRECOMPILE_TARGETS` / `UNIT_TARGET` env (see ci.yml), so the
# literal step commands are shard-independent and stay pinned here.
COMMANDS = {
    "default-build": "cargo test $UNIT_PRECOMPILE_TARGETS --no-run",
    "default-lib": "cargo test --lib",
    "default-unit": 'cargo test --test "$UNIT_TARGET"',
    "acme-lib-build": "cargo test --features acme --lib --no-run",
    "acme-build": "cargo test --features acme --lib --test acme_dns01_tests --no-run",
    "acme-outbound": "cargo test --features acme --lib tls::acme::client::tests",
    "acme-dns": "cargo test --features acme --test acme_dns01_tests",
    "acme-renewal": "cargo test --features acme --lib tls::acme_renewal_resume_tests",
}

STEPS = {
    "default-build": "Precompile inline and hardening test binaries",
    "default-lib": "Run inline lib tests",
    "default-unit": "Run unit tests",
    "acme-lib-build": "Precompile ACME library test harness",
    "acme-build": "Precompile ACME library and DNS hook test binaries",
    "acme-outbound": "Run ACME outbound-boundary regressions",
    "acme-dns": "Run ACME DNS-01 hook cancellation regressions",
    "acme-renewal": "Run ACME renewal crash-recovery regressions",
}
# The optional `acme` feature compiles the library a second time, so its five
# phases live in their own path-gated job (`test-acme`) instead of extending
# the monolithic Unit Tests critical path on every pull request.
# Steps that only one shard executes carry exactly this condition line
# (immediately after `- name:`); every other phase step is unconditional.
STEP_CONDITIONS = {
    "default-lib": "if: matrix.shard == 'lib'",
    "default-unit": "if: matrix.shard != 'lib'",
}
STEP_JOBS = {
    "default-build": "test-unit",
    "default-lib": "test-unit",
    "default-unit": "test-unit",
    "acme-lib-build": "test-acme",
    "acme-build": "test-acme",
    "acme-outbound": "test-acme",
    "acme-dns": "test-acme",
    "acme-renewal": "test-acme",
}

_STEP_BOUNDARY_RE = re.compile(r"(?m)^(?=      - )")
_ACME_UNIT_TESTS_COMMAND_RE = re.compile(r"cargo test[^\n]*--features acme[^\n]*--test unit_tests")
_ACME_CARGO_TEST_LINE_RE = re.compile(r"(?m)^\s+cargo test[^\n]*--features acme")


def contract_errors(workflow: str, manifest: str, tls_modules: str) -> list[str]:
    errors = []
    jobs: dict[str, str] = {}
    for job_name in sorted(set(STEP_JOBS.values())):
        job = re.search(rf"(?ms)^  {re.escape(job_name)}:\n(.*?)(?=^  [\w-]+:\n|\Z)", workflow)
        if job is None:
            return [f"missing {job_name} job"]
        jobs[job_name] = job[1]
    # These steps have a deliberately small, literal shape. Comments cannot
    # satisfy a command, and conditions/continue-on-error/extra shell fail closed.
    last_position = {job_name: -1 for job_name in jobs}
    for phase, name in STEPS.items():
        job_name = STEP_JOBS[phase]
        job_body = jobs[job_name]
        steps = _STEP_BOUNDARY_RE.split(job_body)
        candidates = [step for step in steps if step.startswith(f"      - name: {name}\n")]
        expected = [
            f"- name: {name}",
            *([STEP_CONDITIONS[phase]] if phase in STEP_CONDITIONS else []),
            "run: |",
            "set -euo pipefail",
            'mkdir -p "$RUNNER_TEMP/unit-ci"',
            f"/usr/bin/time --format='wall_seconds=%e max_child_rss_kib=%M major_faults=%F minor_faults=%R exit_status=%x' "
            f'--output="$RUNNER_TEMP/unit-ci/{phase}.time" {COMMANDS[phase]} '
            f'2>&1 | tee "$RUNNER_TEMP/unit-ci/{phase}.log"',
            f"python3 .github/scripts/run_unit_ci.py {phase}",
            "env:",
            "RUST_BACKTRACE: 1",
        ]
        if phase.endswith("-build"):
            command_index = expected.index(next(line for line in expected if "/usr/bin/time" in line))
            expected[command_index] = expected[command_index].replace("--no-run 2>&1", "--no-run --timings 2>&1")
            expected[command_index:command_index] = [
                f'python3 .github/scripts/run_unit_ci.py {phase} --sample-parent "$$" &',
                "unit_sampler_pid=$!",
                "trap 'kill \"$unit_sampler_pid\" 2>/dev/null || true; wait \"$unit_sampler_pid\" || true' EXIT",
            ]
            expected[command_index + 4:command_index + 4] = [
                # Guarded kill: a sampler that already exited normally at its
                # two-hour deadline must not fail a successful compile. The
                # unguarded `wait` still joins it and fails the step when the
                # sampler itself exited nonzero.
                'kill "$unit_sampler_pid" 2>/dev/null || true',
                'wait "$unit_sampler_pid"',
                "trap - EXIT",
                f'cp target/cargo-timings/cargo-timing.html "$RUNNER_TEMP/unit-ci/{phase}.cargo-timing.html"',
            ]
        if len(candidates) != 1 or [
            line.strip() for line in candidates[0].splitlines()
            if line.strip() and not line.lstrip().startswith("#")
        ] != expected:
            errors.append(f"{job_name} must run the unconditional, fail-closed {phase} command")
        position = job_body.find(f"      - name: {name}\n")
        if position <= last_position[job_name]:
            errors.append(f"{job_name} phase missing or out of order: {phase}")
        last_position[job_name] = position
    executable = "\n".join(
        line
        for body in jobs.values()
        for line in body.splitlines()
        if not line.lstrip().startswith("#")
    )
    for shard_line in ('precompile: "--lib"', 'precompile: "--test unit_tests"'):
        if shard_line not in jobs["test-unit"]:
            errors.append(f"test-unit matrix must keep the `{shard_line}` shard")
    for target in ("unit_tests", "unit_plugins_a_tests", "unit_plugins_b_tests", "unit_gateway_core_tests"):
        if f"target: {target}\n" not in jobs["test-unit"]:
            errors.append(f"test-unit matrix must run the {target} target")
    if _ACME_UNIT_TESTS_COMMAND_RE.search(executable):
        errors.append("ACME must not recompile the monolithic unit_tests target")
    if _ACME_CARGO_TEST_LINE_RE.search("\n".join(
        line for line in jobs["test-unit"].splitlines() if not line.lstrip().startswith("#")
    )):
        errors.append("ACME phases must not run inside the monolithic Unit Tests job")
    try:
        cargo = tomllib.loads(manifest)
        targets = [target for target in cargo.get("test", []) if target.get("name") == "acme_dns01_tests"]
        if targets != [{
            "name": "acme_dns01_tests",
            "path": "tests/acme_dns01/mod.rs",
            "required-features": ["acme"],
        }]:
            errors.append("ACME DNS must have its own explicit required-features libtest target")
        if cargo.get("package", {}).get("autotests", True) is not True:
            errors.append("default test auto-discovery must remain enabled")
        if "acme" in cargo.get("features", {}).get("default", []):
            errors.append("ACME must remain optional")
    except (tomllib.TOMLDecodeError, TypeError, AttributeError) as error:
        errors.append(f"invalid Cargo target graph: {error}")
    if "acme_dns01" in tls_modules:
        errors.append("DNS hook tests must not remain linked into unit_tests")
    return errors


def check_repository() -> list[str]:
    return contract_errors(
        Path(".github/workflows/ci.yml").read_text(),
        Path("Cargo.toml").read_text(),
        Path("tests/unit/tls/mod.rs").read_text(),
    )


def output_for(phase: str, *, passed: int | None = None, ignored: int = 0, filtered: int = 0) -> str:
    names = REQUIRED_TESTS.get(phase, set())
    count = minimum_passed(phase) if passed is None else passed
    return "\n".join(f"test {name} ... ok" for name in sorted(names)) + (
        f"\ntest result: ok. {count} passed; 0 failed; {ignored} ignored; "
        f"0 measured; {filtered} filtered out; finished in 0.10s\n"
    )


class CompileTelemetryTests(unittest.TestCase):
    def test_proc_fields_keep_faults_cpu_start_identity_and_memory_separate(self):
        # Fields 3..22 of proc(5) stat; comm may contain spaces and parentheses.
        fields = ["S", "42", "0", "0", "0", "0", "0", "101", "999", "7", "888", "23", "31", "0", "0", "0", "0", "0", "0", "456"]
        metrics = proc_metrics("123 (rustc (worker)) " + " ".join(fields),
                               "Name:\trustc\nVmRSS:\t1024 kB\nVmSwap:\t512 kB\n")
        self.assertEqual(metrics, {
            "start_ticks": 456, "minor_faults": 101, "major_faults": 7,
            "cpu_ticks": 54, "rss_kib": 1024, "swap_kib": 512,
        })
        self.assertEqual(proc_metrics("123 (rustc) " + " ".join(fields), "")["rss_kib"], 0)
        with self.assertRaises(ValueError):
            proc_metrics("invalid", "")

    def test_identity_never_reports_arbitrary_arguments_or_paths(self):
        self.assertEqual(compiler_identity("rustc", b"/private/path/rustc\0--crate-name\0unit_tests\0--test\0secret=value\0"),
                         {"comm": "rustc", "test_harness": True, "crate": "unit_tests"})
        for value in (b"/private/path", b"token=value", b"not a crate", b"\xff"):
            self.assertEqual(compiler_identity("rustc", b"rustc\0--crate-name\0" + value + b"\0"),
                             {"comm": "rustc", "test_harness": False})
        self.assertEqual(compiler_identity("sccache", b"sccache\0--secret\0value\0"), {"comm": "sccache"})


PHASES_WITH_FLOORS = (*MINIMUM_PASSED, "default-unit")


class SelectionTests(unittest.TestCase):
    def setUp(self):
        self.shard_env = patch.dict("os.environ", {"UNIT_SHARD": "core"})
        self.shard_env.start()
        self.addCleanup(self.shard_env.stop)

    def test_every_existing_acme_test_is_required(self):
        self.assertEqual({key: len(value) for key, value in REQUIRED_TESTS.items()}, {
            "acme-outbound": 20, "acme-dns": 2, "acme-renewal": 16,
        })
        for phase in PHASES_WITH_FLOORS:
            validate_output(phase, output_for(phase))
            validate_output(phase, output_for(phase, passed=minimum_passed(phase) + 1))

    def test_every_unit_shard_has_its_own_floor(self):
        for shard, floor in UNIT_SHARD_MINIMUM_PASSED.items():
            with self.subTest(shard=shard), patch.dict("os.environ", {"UNIT_SHARD": shard}):
                validate_output("default-unit", output_for("default-unit", passed=floor))
                with self.assertRaises(ValueError):
                    validate_output("default-unit", output_for("default-unit", passed=floor - 1))
        for shard in ("", "unknown", "CORE"):
            with self.subTest(shard=shard), patch.dict("os.environ", {"UNIT_SHARD": shard}), self.assertRaises(ValueError):
                validate_output("default-unit", output_for("default-unit", passed=100000))

    def test_missing_empty_failed_or_duplicate_summary_is_rejected(self):
        for phase in PHASES_WITH_FLOORS:
            for output in ("", output_for(phase, passed=0), output_for(phase, passed=minimum_passed(phase) - 1),
                           output_for(phase).replace("0 failed", "1 failed"), output_for(phase) * 2):
                with self.subTest(phase=phase, output=output), self.assertRaises(ValueError):
                    validate_output(phase, output)

    def test_each_missing_named_assertion_fails_even_with_same_total(self):
        for phase, names in REQUIRED_TESTS.items():
            for name in names:
                with self.subTest(phase=phase, name=name), self.assertRaises(ValueError):
                    validate_output(phase, output_for(phase).replace(f"test {name} ... ok", "test unrelated ... ok"))

    def test_ignored_and_filtered_selections_fail_closed(self):
        for phase in PHASES_WITH_FLOORS:
            if phase != "default-lib":
                with self.subTest(phase=phase), self.assertRaises(ValueError):
                    validate_output(phase, output_for(phase, ignored=1))
        validate_output("default-lib", output_for("default-lib", ignored=10))
        for phase in ("default-lib", "default-unit", "acme-dns"):
            with self.subTest(phase=phase), self.assertRaises(ValueError):
                validate_output(phase, output_for(phase, filtered=1))


class ContractTests(unittest.TestCase):
    def setUp(self):
        self.workflow = Path(".github/workflows/ci.yml").read_text()
        self.manifest = Path("Cargo.toml").read_text()
        self.modules = Path("tests/unit/tls/mod.rs").read_text()

    def check(self, workflow=None, manifest=None, modules=None):
        return contract_errors(
            self.workflow if workflow is None else workflow,
            self.manifest if manifest is None else manifest,
            self.modules if modules is None else modules,
        )

    def test_repository_contract(self):
        self.assertEqual(self.check(), [])

    def test_missing_disabled_or_masked_commands_are_rejected(self):
        for phase, name in STEPS.items():
            reporter = f"python3 .github/scripts/run_unit_ci.py {phase}"
            for before, after in (
                (reporter, "# " + reporter),
                (reporter, reporter + " || true"),
                (reporter, reporter + "\n        if: false"),
                (reporter, reporter + "\n        continue-on-error: true"),
                (COMMANDS[phase], "echo " + COMMANDS[phase]),
                (f'{phase}.time"', 'wrong-phase.time"'),
                (f'{phase}.log"', f'{phase}.log" || true'),
                (f'{phase}.log"', 'wrong-phase.log"'),
            ):
                with self.subTest(phase=phase, replacement=after):
                    self.assertTrue(self.check(workflow=self.workflow.replace(before, after)))
            self.assertTrue(self.check(workflow=self.workflow.replace(f"- name: {name}", "- name: Removed", 1)))

    def test_pipeline_failure_guards_and_timing_cannot_be_removed(self):
        for before, after in (
            ("set -euo pipefail", "set -eu"),
            ("set -euo pipefail", "set -uo pipefail"),
            ("set -euo pipefail", "set -euo pipefail; set +e"),
            ("2>&1 | tee", "2>&1 || tee"),
            ("/usr/bin/time --format=", "echo --format="),
            ("exit_status=%x", "exit_status=0"),
        ):
            with self.subTest(replacement=after):
                self.assertTrue(self.check(workflow=self.workflow.replace(before, after)))

    def test_monolith_rebuild_missing_target_or_feature_gate_are_rejected(self):
        self.assertTrue(self.check(workflow=self.workflow.replace("--test acme_dns01_tests", "--test unit_tests")))
        for before, after in (
            ('precompile: "--lib"', 'precompile: "--tests"'),
            ("target: unit_plugins_b_tests\n", "target: unit_tests\n"),
            ("if: matrix.shard == 'lib'\n        # Covers", "if: false\n        # Covers"),
            ("if: matrix.shard != 'lib'\n        run: |", "if: matrix.shard == 'core'\n        run: |"),
        ):
            with self.subTest(before=before):
                self.assertTrue(self.check(workflow=self.workflow.replace(before, after, 1)))
        for before, after in (
            ('required-features = ["acme"]', 'required-features = []'),
            ('name = "acme_dns01_tests"', 'name = "missing_tests"'),
            ('path = "tests/acme_dns01/mod.rs"', 'path = "tests/unit_tests.rs"'),
            ('default = ["crypto-ring"]', 'default = ["crypto-ring", "acme"]'),
            ('[package]', '[package]\nautotests = false'),
        ):
            with self.subTest(before=before):
                self.assertTrue(self.check(manifest=self.manifest.replace(before, after, 1)))
        self.assertTrue(self.check(modules=self.modules + "mod acme_dns01_hook_tests;\n"))


class ReportTests(unittest.TestCase):
    def test_missing_proof_and_failed_commands_cannot_turn_green(self):
        success = "wall_seconds=1.25 max_child_rss_kib=2048 major_faults=3 minor_faults=40 exit_status=0\n"
        for phase in ("acme-dns", "acme-build"):
            for usage, output, expected in (
                (success, output_for("acme-dns"), 0),
                (success.replace("exit_status=0", "exit_status=42"), output_for("acme-dns"), 1),
                ("Command terminated by signal 15\n" + success, output_for("acme-dns"), 1),
                ("", output_for("acme-dns"), 1),
                (None, output_for("acme-dns"), 1),
                (success, None, 1),
                (success, "", 0 if phase.endswith("-build") else 1),
            ):
                with self.subTest(phase=phase, usage=usage, output=output), tempfile.TemporaryDirectory() as root:
                    logs = Path(root) / "unit-ci"
                    logs.mkdir()
                    if usage is not None:
                        (logs / f"{phase}.time").write_text(usage)
                    if output is not None:
                        (logs / f"{phase}.log").write_text(output)
                    summary = Path(root) / "summary.md"
                    with (
                        patch.dict("os.environ", {"RUNNER_TEMP": root, "GITHUB_STEP_SUMMARY": str(summary)}),
                        patch("sys.argv", ["run_unit_ci.py", phase]),
                        patch("sys.stdout", new_callable=io.StringIO),
                        patch("sys.stderr", new_callable=io.StringIO),
                    ):
                        self.assertEqual(main(), expected)
                    self.assertEqual(summary.exists(), expected == 0)
                    if expected == 0:
                        self.assertIn("1.25s; maximum child RSS: 2048 KiB", summary.read_text())
                        self.assertIn("precompile" if phase.endswith("-build") else "2 passed", summary.read_text())

    def test_malformed_or_duplicate_telemetry_is_rejected(self):
        success = "wall_seconds=1.25 max_child_rss_kib=2048 major_faults=3 minor_faults=40 exit_status=0\n"
        for usage in (success * 2, success.replace("1.25", "nan"), success.replace("2048", "-1"),
                      success.replace(" exit_status=0", "")):
            with self.subTest(usage=usage), self.assertRaises(ValueError):
                validate_usage("acme-dns", usage)


class PipelineTests(unittest.TestCase):
    # These literal shell fixtures execute only in remote CI, never Cargo.
    # ContractTests separately pin every workflow to this pipeline shape.
    def test_command_failure_is_fatal_even_when_tee_succeeds(self):
        with tempfile.TemporaryDirectory() as root:
            result = subprocess.run(
                ["bash", "-c", """set -euo pipefail
/usr/bin/time --format='wall_seconds=%e max_child_rss_kib=%M major_faults=%F minor_faults=%R exit_status=%x' --output=phase.time bash -c 'echo command-output; exit 42' 2>&1 | tee phase.log
echo reporter-ran > reporter.marker
"""],
                cwd=root, capture_output=True, text=True, check=False, timeout=10,
            )
            self.assertEqual(result.returncode, 42)
            self.assertIn("command-output", (Path(root) / "phase.log").read_text())
            self.assertFalse((Path(root) / "reporter.marker").exists())

    def test_sampler_stop_tolerates_normal_expiry_and_still_joins(self):
        # Fixed fixture mirroring the workflow stop sequence: the sampler has
        # already exited normally (its two-hour deadline) before the stop.
        with tempfile.TemporaryDirectory() as root:
            result = subprocess.run(
                ["bash", "-c", """set -euo pipefail
bash -c 'exit 0' &
unit_sampler_pid=$!
sleep 1
kill "$unit_sampler_pid" 2>/dev/null || true
wait "$unit_sampler_pid"
echo stopped > stopped.marker
"""],
                cwd=root, capture_output=True, text=True, check=False, timeout=10,
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertTrue((Path(root) / "stopped.marker").exists())

    def test_sampler_stop_surfaces_a_failed_sampler(self):
        with tempfile.TemporaryDirectory() as root:
            result = subprocess.run(
                ["bash", "-c", """set -euo pipefail
bash -c 'exit 3' &
unit_sampler_pid=$!
sleep 1
kill "$unit_sampler_pid" 2>/dev/null || true
wait "$unit_sampler_pid"
echo stopped > stopped.marker
"""],
                cwd=root, capture_output=True, text=True, check=False, timeout=10,
            )
            self.assertEqual(result.returncode, 3)
            self.assertFalse((Path(root) / "stopped.marker").exists())

    def test_sampler_stop_still_stops_a_running_sampler(self):
        with tempfile.TemporaryDirectory() as root:
            result = subprocess.run(
                ["bash", "-c", """set -euo pipefail
python3 -c 'import signal, sys, time; signal.signal(signal.SIGTERM, lambda *args: sys.exit(0)); time.sleep(30)' &
unit_sampler_pid=$!
sleep 1
kill "$unit_sampler_pid" 2>/dev/null || true
wait "$unit_sampler_pid"
echo stopped > stopped.marker
"""],
                cwd=root, capture_output=True, text=True, check=False, timeout=10,
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertTrue((Path(root) / "stopped.marker").exists())

    def test_every_sampler_caller_uses_the_guarded_stop(self):
        for workflow in (".github/workflows/ci.yml",):
            lines = Path(workflow).read_text().splitlines()
            stops = [line.strip() for line in lines if "unit_sampler_pid" in line]
            self.assertNotIn('kill "$unit_sampler_pid"', stops, workflow)
            guarded = stops.count('kill "$unit_sampler_pid" 2>/dev/null || true')
            joined = stops.count('wait "$unit_sampler_pid"')
            self.assertGreater(guarded, 0, workflow)
            self.assertEqual(guarded, joined, workflow)

    def test_tee_failure_is_fatal_even_when_command_succeeds(self):
        with tempfile.TemporaryDirectory() as root:
            result = subprocess.run(
                ["bash", "-c", """set -euo pipefail
/usr/bin/time --format='wall_seconds=%e max_child_rss_kib=%M major_faults=%F minor_faults=%R exit_status=%x' --output=phase.time echo command-output 2>&1 | tee missing-directory/phase.log
echo reporter-ran > reporter.marker
"""],
                cwd=root, capture_output=True, text=True, check=False, timeout=10,
            )
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("exit_status=0", (Path(root) / "phase.time").read_text())
            self.assertFalse((Path(root) / "reporter.marker").exists())


class SnapshotSwapTests(unittest.TestCase):
    """Swap files on a dm-snapshot root are written out before a compile."""

    HEADER = "Filename\tType\tSize\tUsed\tPriority\n"
    SWAP_BYTES = 40 * 1024 * 1024

    def run_script(self, *, device: str, target: str = "snapshot", kind: str = "file",
                   failing: str = "") -> tuple[subprocess.CompletedProcess, list[str], bytes]:
        with tempfile.TemporaryDirectory() as root:
            base = Path(root)
            swap = base / "swapfile"
            # No zero byte anywhere, so a block that is not written shows.
            swap.write_bytes(b"previous contents".ljust(self.SWAP_BYTES, b"x"))
            swaps = base / "swaps"
            swaps.write_text(self.HEADER + f"{swap}\t{kind}\t40956\t0\t-1\n")
            tools = base / "tools"
            tools.mkdir()
            log = base / "calls"
            log.touch()
            # `sudo` records the command. Only `dd` really runs, without the
            # direct I/O flag that a tmpfs temp directory would refuse.
            fakes = {
                "findmnt": f"echo {device}\n",
                "sudo": f"""echo "$*" >> '{log}'
if [ "$1" = '{failing}' ]; then exit 1; fi
case "$1" in
  dmsetup) echo "0 312248287 {target} 1/2 3" ;;
  dd)
    args=()
    for arg in "$@"; do
      if [ "$arg" != oflag=direct ]; then args+=("$arg"); fi
    done
    exec "${{args[@]}}"
    ;;
esac
""",
            }
            for name, body in fakes.items():
                tool = tools / name
                tool.write_text("#!/usr/bin/env bash\n" + body)
                tool.chmod(0o755)
            result = subprocess.run(
                ["bash", ".github/scripts/prewrite_snapshot_swap.sh"],
                env={**os.environ, "PATH": f"{tools}:{os.environ['PATH']}",
                     "SWAPS_FILE": str(swaps)},
                capture_output=True, text=True, check=False, timeout=60,
            )
            commands = [line.split()[0] for line in log.read_text().splitlines()]
            return result, commands, swap.read_bytes()

    def test_swap_file_on_a_snapshot_is_written_in_full_and_reenabled(self):
        result, commands, contents = self.run_script(device="/dev/mapper/cow-root")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(commands, ["dmsetup", "swapoff", "dd", "mkswap", "swapon"])
        self.assertEqual(len(contents), self.SWAP_BYTES)
        self.assertFalse(any(contents))
        self.assertIn("Wrote out swap file", result.stdout)

    def test_other_swap_layouts_are_left_alone(self):
        untouched = (
            ({"device": "/dev/nvme0n1p1"}, []),
            ({"device": "/dev/mapper/cow-root", "kind": "partition"}, []),
            ({"device": "/dev/mapper/vg-root", "target": "linear"}, ["dmsetup"]),
        )
        for arguments, expected in untouched:
            with self.subTest(arguments):
                result, commands, contents = self.run_script(**arguments)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(commands, expected)
                self.assertTrue(contents.startswith(b"previous contents"))

    def test_a_failed_command_fails_the_step(self):
        for failing in ("dmsetup", "swapoff", "dd", "mkswap", "swapon"):
            with self.subTest(failing):
                result, commands, _ = self.run_script(
                    device="/dev/mapper/cow-root", failing=failing,
                )
                self.assertNotEqual(result.returncode, 0)
                self.assertEqual(commands[-1], failing)
                self.assertNotIn("Wrote out swap file", result.stdout)

    def test_rust_setup_prepares_swap_through_the_fast_linker_action(self):
        linker = Path(".github/actions/setup-fast-linker/action.yml").read_text()
        steps = linker.split("\n  steps:\n", 1)[1]
        runs = re.findall(r"^ +(?:- )?(?:run|uses): (.+)$", steps, re.MULTILINE)
        self.assertEqual(runs[0], "bash .github/scripts/prewrite_snapshot_swap.sh")
        setup = Path(".github/actions/setup-rust-ci/action.yml").read_text()
        self.assertEqual(setup.count("- uses: ./.github/actions/setup-fast-linker\n"), 1)

    def test_lint_prepares_the_swap_file_it_adds_after_setup(self):
        workflow = Path(".github/workflows/ci.yml").read_text()
        lint = re.search(r"(?ms)^  lint:\n(.*?)(?=^  [a-z][a-z0-9-]*:\n)", workflow)
        self.assertIsNotNone(lint)
        self.assertIn(
            '&& sudo swapon "$ferrum_swap" \\\n'
            "            && bash .github/scripts/prewrite_snapshot_swap.sh; then",
            lint[1],
        )
        # Clippy must not start on a file that could neither be prepared nor
        # switched off.
        self.assertIn('if grep -qF "$ferrum_swap" /proc/swaps; then\n', lint[1])


def self_test() -> list[str]:
    suite = unittest.TestSuite(
        unittest.defaultTestLoader.loadTestsFromTestCase(case)
        for case in (CompileTelemetryTests, SelectionTests, ContractTests, ReportTests, PipelineTests,
                     SnapshotSwapTests)
    )
    result = unittest.TextTestRunner(verbosity=1).run(suite)
    return [] if result.wasSuccessful() else ["unit CI selection/target self-tests failed"]


if __name__ == "__main__":
    raise SystemExit(bool(self_test() or check_repository()))
