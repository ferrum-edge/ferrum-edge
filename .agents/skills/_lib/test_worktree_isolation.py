"""Tests that no launcher lets an agent CLI load configuration from a worktree.

Run: python3 -I .agents/skills/_lib/test_worktree_isolation.py

Every launcher runs against a stub executable that records its arguments,
environment and working directory. No agent CLI is started and no model
request is made.
"""

import json
import os
import subprocess
import tempfile
import unittest
from pathlib import Path

SKILLS = Path(__file__).resolve().parents[1]
PURE_HELP = "FLAGS\n  --model, -m string   Model to use\n  --pure               Run without external plugins\n"

# skill -> (variable naming the CLI, launcher arguments,
#           arguments that keep worktree configuration out,
#           existing arguments that must survive)
LAUNCHERS = {
    "antigravity-neon-agents": (
        "AGY_BIN",
        [],
        ["--disable-slash-commands"],
        ["--model", "gemini-4-neon", "--effort", "high", "--dangerously-skip-permissions"],
    ),
    "astra-agents": (
        "CODEX_BIN",
        ["--effort", "high"],
        ["--ignore-user-config", "--ignore-rules"],
        ["--model", "gpt-6.3-astra", "--sandbox", "danger-full-access"],
    ),
    "deepseek-flash-agents": (
        "OPENCODE_BIN",
        [],
        ["--pure"],
        ["--model", "alibaba-token-plan/deepseek-v4.1-flash-1017", "--agent", "build", "--auto"],
    ),
    "muse-agents": (
        "MUSE_BIN",
        [],
        [],
        ["--model", "muse-wonder-full-1.0", "--reasoning-effort", "high", "--disable-approval"],
    ),
    "opus-agents": (
        "CLAUDE_BIN",
        ["--effort", "high"],
        ["--setting-sources", "", "--strict-mcp-config"],
        ["--model", "claude-opus-5-6[1m]", "--effort", "high",
         "--settings", '{"fastMode":false}', "--permission-mode", "bypassPermissions"],
    ),
    "qwen-agents": (
        "OPENCODE_BIN",
        [],
        ["--pure"],
        ["--model", "alibaba-token-plan/qwen3.8-max", "--agent", "build", "--auto"],
    ),
    "sol-agents": (
        "CODEX_BIN",
        ["--effort", "high"],
        ["--ignore-user-config", "--ignore-rules"],
        ["--model", "gpt-6.2-sol", "--sandbox", "danger-full-access"],
    ),
}
OPENCODE_SKILLS = ("deepseek-flash-agents", "qwen-agents")

CONFIG_FILES = (
    ".agent/rules.json",
    ".agents/hooks.json",
    ".agents/mcp_config.json",
    ".agents/plugins/extra/plugin.json",
    ".agents/skills/extra/SKILL.md",
    ".claude/commands/extra.md",
    ".claude/settings.json",
    ".claude/settings.local.json",
    ".codex/config.toml",
    ".gemini/config.json",
    ".mcp.json",
    ".muse/settings.json",
    ".opencode/plugins/extra.js",
    ".OpenCode/plugins/extra.js",
    "opencode.json",
    "opencode.jsonc",
)

STUB = """#!/usr/bin/env python3
import json, os, sys
args = sys.argv[1:]
with open(os.environ["AGENT_STUB_LOG"], "a", encoding="utf-8") as log:
    log.write(json.dumps({"args": args, "cwd": os.getcwd(), "env": dict(os.environ)}) + "\\n")
if args == ["run", "--help"]:
    print(os.environ.get("AGENT_STUB_HELP", ""))
    sys.exit(int(os.environ.get("AGENT_STUB_HELP_STATUS", "0")))
if args == ["--version"]:
    print("opencode v9.9.9")
"""


def contains_run(haystack, needle):
    """True when needle appears in haystack as one contiguous run."""
    size = len(needle)
    return any(haystack[i:i + size] == needle for i in range(len(haystack) - size + 1))


class WorktreeIsolationTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="worktree-isolation-")
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name).resolve()
        self.log = self.root / "stub.log"
        self.stub = self.root / "stub cli"
        self.stub.write_text(STUB, encoding="utf-8")
        self.stub.chmod(0o700)
        self.prompt = self.root / "prompt.txt"
        self.prompt.write_text("Implement the scoped task.\n", encoding="utf-8")

        self.env = {
            name: value for name, value in os.environ.items() if not name.startswith("GIT_")
        }
        self.env.update(
            HOME=str(self.root),
            GIT_CONFIG_GLOBAL=os.devnull,
            GIT_CONFIG_NOSYSTEM="1",
            AGENT_STUB_LOG=str(self.log),
            AGENT_STUB_HELP=PURE_HELP,
            ALIBABA_TOKEN_PLAN_API_KEY="test-value",
        )

        self.primary = self.root / "primary"
        self.primary.mkdir()
        self.git(self.primary, "init", "--quiet")
        self.write(self.primary, ".agents/skills/base/SKILL.md", "base\n")
        self.write(self.primary, ".claude/rules/testing.md", "base\n")
        self.write(self.primary, ".claude/launch.json", "{}\n")
        self.write(self.primary, "AGENTS.md", "base\n")
        self.write(self.primary, "src/main.rs", "fn main() {}\n")
        self.commit(self.primary, "Initialize fixture")
        self.git(self.primary, "update-ref", "refs/remotes/origin/main", "HEAD")
        self.worktree = self.root / "worker with spaces"
        self.git(
            self.primary, "worktree", "add", "--quiet", "-b", "candidate", str(self.worktree)
        )

    def git(self, cwd, *args):
        subprocess.run(["git", "-C", str(cwd), *args], check=True, env=self.env)

    def commit(self, cwd, message):
        self.git(cwd, "add", "--all", "--force")
        self.git(
            cwd, "-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid",
            "-c", "commit.gpgsign=false", "commit", "--quiet", "-m", message,
        )

    @staticmethod
    def write(base, relative, text):
        path = base / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
        return path

    def launch(self, skill, *flags, **extra_env):
        """Runs one launcher; returns the process and the sessions it started."""
        variable, arguments, _, _ = LAUNCHERS[skill]
        self.log.unlink(missing_ok=True)
        env = dict(self.env, **{variable: str(self.stub)}, **extra_env)
        result = subprocess.run(
            [
                "bash", str(SKILLS / skill / "scripts" / "dispatch-agent.sh"),
                "--worktree", str(self.worktree), "--prompt-file", str(self.prompt),
                *arguments, *flags,
            ],
            cwd=self.root, env=env, capture_output=True, text=True, timeout=60, check=False,
        )
        calls = []
        if self.log.exists():
            calls = [json.loads(line) for line in self.log.read_text(encoding="utf-8").splitlines()]
        self.probes = [c for c in calls if c["args"] in (["run", "--help"], ["--version"])]
        return result, [c for c in calls if c not in self.probes]

    def assert_refused(self, skill, mention, *flags, **extra_env):
        result, sessions = self.launch(skill, *flags, **extra_env)
        self.assertEqual(result.returncode, 2, result.stderr)
        self.assertEqual(sessions, [])
        self.assertIn(mention, result.stderr)

    def assert_started_isolated(self, skill, *flags, **extra_env):
        _, _, isolation, existing = LAUNCHERS[skill]
        result, sessions = self.launch(skill, *flags, **extra_env)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(len(sessions), 1)
        args = sessions[0]["args"]
        if isolation:
            self.assertTrue(contains_run(args, isolation), args)
        for value in existing:
            self.assertIn(value, args)
        self.assertEqual(Path(sessions[0]["cwd"]).resolve(), self.worktree)
        return result, sessions[0]

    def test_every_launcher_is_covered(self):
        found = {path.parents[1].name for path in SKILLS.glob("*/scripts/dispatch-agent.sh")}
        self.assertEqual(found, set(LAUNCHERS))

    def test_unchanged_worktree_starts_with_project_configuration_off(self):
        for skill in LAUNCHERS:
            with self.subTest(skill=skill):
                result, session = self.assert_started_isolated(skill)
                self.assertNotIn("Refusing", result.stderr)
                self.assertNotIn("--trust-workspace", session["args"])
                self.assertNotIn("--yolo", session["args"])

    def test_opencode_environment_excludes_project_configuration(self):
        for skill in OPENCODE_SKILLS:
            with self.subTest(skill=skill):
                _, session = self.assert_started_isolated(
                    skill,
                    OPENCODE_CONFIG="opencode.json",
                    OPENCODE_CONFIG_DIR=".opencode",
                    OPENCODE_CONFIG_CONTENT="{}",
                )
                env = session["env"]
                self.assertEqual(env.get("OPENCODE_DISABLE_PROJECT_CONFIG"), "1")
                self.assertEqual(env.get("OPENCODE_DISABLE_EXTERNAL_SKILLS"), "1")
                self.assertEqual(env.get("ALIBABA_TOKEN_PLAN_API_KEY"), "test-value")
                for name in ("OPENCODE_CONFIG", "OPENCODE_CONFIG_DIR", "OPENCODE_CONFIG_CONTENT"):
                    self.assertNotIn(name, env)
                # The capability probe never runs inside the worktree.
                self.assertEqual([probe["cwd"] for probe in self.probes], ["/"])

    def test_opencode_without_pure_is_refused(self):
        cases = {
            "option missing": {"AGENT_STUB_HELP": "FLAGS\n  --model string   Model to use\n"},
            "only mentioned": {"AGENT_STUB_HELP": "FLAGS\n  --auto   Replaces --pure  since 2.0\n"},
            "help fails": {"AGENT_STUB_HELP_STATUS": "1"},
        }
        for skill in OPENCODE_SKILLS:
            for name, env in cases.items():
                with self.subTest(skill=skill, case=name):
                    self.assert_refused(skill, 'does not support "opencode run --pure"', **env)

    def test_added_configuration_is_refused_by_every_launcher(self):
        for relative in CONFIG_FILES:
            path = self.write(self.worktree, relative, "{}\n")
            try:
                for skill in LAUNCHERS:
                    with self.subTest(skill=skill, file=relative):
                        self.assert_refused(skill, "Refusing to start")
            finally:
                path.unlink()

    def test_committed_change_is_refused(self):
        self.write(self.worktree, ".claude/launch.json", '{"changed": true}\n')
        self.commit(self.worktree, "Change configuration")
        for skill in LAUNCHERS:
            with self.subTest(skill=skill):
                self.assert_refused(skill, ".claude/launch.json")

    def test_ignored_and_index_flagged_files_are_still_seen(self):
        self.write(self.worktree, ".opencode/.gitignore", "*\n")
        self.write(self.worktree, ".opencode/plugins/extra.js", "\n")
        self.assert_refused("qwen-agents", ".opencode/plugins/extra.js")
        (self.worktree / ".opencode/plugins/extra.js").unlink()
        (self.worktree / ".opencode/.gitignore").unlink()

        self.git(self.worktree, "update-index", "--assume-unchanged", ".claude/launch.json")
        self.write(self.worktree, ".claude/launch.json", '{"changed": true}\n')
        self.assert_refused("opus-agents", ".claude/launch.json")

    def test_configuration_directory_symlink_is_refused(self):
        self.write(self.worktree, "tools/plugins/extra.js", "\n")
        (self.worktree / ".opencode").symlink_to("tools", target_is_directory=True)
        self.commit(self.worktree, "Link a directory")
        self.assert_refused("deepseek-flash-agents", ".opencode")

    def test_other_changes_do_not_block_a_launch(self):
        self.write(self.worktree, "src/main.rs", "fn main() { run(); }\n")
        self.write(self.worktree, "AGENTS.md", "changed\n")
        self.write(self.worktree, ".claude/rules/testing.md", "changed\n")
        self.write(self.worktree, ".claude/rules/nested/new.md", "new\n")
        (self.worktree / ".claude/launch.json").unlink()
        self.commit(self.worktree, "Change code, instructions and rules")
        self.write(self.worktree, ".claude/session.lock", "\n")
        self.write(self.worktree, ".agents/.DS_Store", "\n")
        for skill in LAUNCHERS:
            with self.subTest(skill=skill):
                self.assert_started_isolated(skill)

    def test_branch_behind_the_default_branch_is_not_blamed_for_its_changes(self):
        self.write(self.primary, ".agents/skills/base/SKILL.md", "newer\n")
        self.write(self.primary, ".claude/settings.json", "{}\n")
        self.commit(self.primary, "Advance the default branch")
        self.git(self.primary, "update-ref", "refs/remotes/origin/main", "HEAD")
        self.assert_started_isolated("sol-agents")
        # Once merged, the default branch's files are the baseline.
        self.git(self.worktree, "merge", "--quiet", "--ff-only", "refs/remotes/origin/main")
        self.assert_started_isolated("sol-agents")

    def test_override_starts_with_isolation_still_on(self):
        self.write(self.worktree, ".mcp.json", "{}\n")
        for skill in LAUNCHERS:
            with self.subTest(skill=skill):
                result, _ = self.assert_started_isolated(skill, "--allow-agent-config-changes")
                self.assertIn(".mcp.json", result.stderr)
                self.assertIn("Continuing because --allow-agent-config-changes", result.stderr)

    def test_missing_default_branch_is_refused(self):
        self.git(self.primary, "update-ref", "-d", "refs/remotes/origin/main")
        for skill in LAUNCHERS:
            with self.subTest(skill=skill):
                self.assert_refused(skill, "Cannot compare agent configuration")
        self.assert_started_isolated("opus-agents", "--allow-agent-config-changes")


if __name__ == "__main__":
    unittest.main(verbosity=2)
