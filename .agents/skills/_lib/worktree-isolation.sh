# shellcheck shell=bash
#
# Keeps an agent CLI from loading its configuration out of the worktree it is
# started in. Sourced by .agents/skills/*/scripts/dispatch-agent.sh together
# with resolve-agent-bin.sh.
#
# A worktree often holds a branch the operator has not reviewed yet, and agent
# CLIs load plugins, hooks, MCP servers, settings and skills from their working
# directory. Two independent layers keep the branch from choosing those:
#   1. each launcher turns project-level configuration off with the CLI's own
#      flags or environment variables;
#   2. require_unchanged_agent_config refuses to start when the worktree holds
#      such a file that the default branch does not hold in the same form.

# Worktree-root entries that at least one dispatched CLI can load. An entry
# covers the file itself and everything below it. Matching ignores case,
# because the CLIs find these files on case-insensitive file systems too.
AGENT_CONFIG_PATHSPECS=(
  ':(top,icase).agent'
  ':(top,icase).agents'
  ':(top,icase).claude'
  ':(top,icase).codex'
  ':(top,icase).gemini'
  ':(top,icase).muse'
  ':(top,icase).opencode'
  ':(top,icase).mcp.json'
  ':(top,icase)opencode.json'
  ':(top,icase)opencode.jsonc'
  # Not configuration for any launched CLI: plain-text rules the briefs tell
  # workers to read, nested worktrees, and lock files an earlier session left.
  ':(top,icase,exclude,glob).claude/rules/**/*.md'
  ':(top,icase,exclude).claude/worktrees'
  ':(top,icase,exclude,glob).claude/*.lock'
)

# list_changed_agent_config <worktree-root> <base-commit> <scratch-dir>
# Writes the NUL-separated paths to <scratch-dir>/paths. It compares the files
# on disk, because those are what a CLI loads, and uses its own index, so
# ignored files and index flags such as assume-unchanged hide nothing.
list_changed_agent_config() {
  local worktree_root=$1 base=$2 scratch=$3
  (
    export GIT_INDEX_FILE="$scratch/index"
    git -C "$worktree_root" -c core.fsmonitor=false read-tree "$base" \
      && git -C "$worktree_root" -c core.fsmonitor=false diff --name-only -z \
        --no-ext-diff --no-textconv --no-renames --no-relative --diff-filter=d \
        -- "${AGENT_CONFIG_PATHSPECS[@]}" > "$scratch/paths" \
      && git -C "$worktree_root" -c core.fsmonitor=false ls-files -z --others \
        -- "${AGENT_CONFIG_PATHSPECS[@]}" >> "$scratch/paths"
  )
}

# require_unchanged_agent_config <worktree-root> <allow-changes: true|false>
# Returns 2 when the worktree adds or changes a loadable file compared with the
# point where it left the default branch, or when that cannot be determined.
# `true` (the launchers' --allow-agent-config-changes) reports and continues.
require_unchanged_agent_config() {
  local worktree_root=$1 allow_changes=$2
  local base_ref='' base='' scratch='' path='' compared='true'
  local changed=()

  base_ref=$(git -C "$worktree_root" symbolic-ref --quiet refs/remotes/origin/HEAD) \
    || base_ref='refs/remotes/origin/main'
  if base=$(git -C "$worktree_root" merge-base HEAD "$base_ref" 2>/dev/null); then
    scratch=$(mktemp -d "${TMPDIR:-/tmp}/agent-config-check.XXXXXX") || return 2
    if list_changed_agent_config "$worktree_root" "$base" "$scratch"; then
      while IFS= read -r -d '' path; do
        # Finder metadata; a directory or link of that name still counts.
        if [[ "$path" == */.DS_Store && ! -L "$worktree_root/$path" ]]; then
          continue
        fi
        changed+=("$path")
      done < "$scratch/paths"
    else
      compared='false'
    fi
    rm -rf -- "$scratch"
  else
    compared='false'
  fi

  if [[ "$compared" == 'false' ]]; then
    printf 'Cannot compare agent configuration in %s with %s.\n' \
      "$worktree_root" "$base_ref" >&2
    if [[ "$allow_changes" == 'true' ]]; then
      printf 'Continuing because --allow-agent-config-changes was given.\n' >&2
      return 0
    fi
    printf 'Refusing to start. Run "git fetch origin" in a full clone and try again.\n' >&2
    return 2
  fi

  ((${#changed[@]})) || return 0

  printf 'This worktree adds or changes files an agent CLI can load at startup (compared with %s at %s):\n' \
    "$base_ref" "$base" >&2
  printf '  %q\n' "${changed[@]}" >&2
  if [[ "$allow_changes" == 'true' ]]; then
    printf 'Continuing because --allow-agent-config-changes was given.\n' >&2
    return 0
  fi
  printf 'Refusing to start. If they came from the default branch, run "git fetch origin" and try again.\n' >&2
  printf 'Pass --allow-agent-config-changes only for a branch you wrote yourself or have fully reviewed.\n' >&2
  return 2
}

# isolate_opencode_project_config
# Leaves opencode with the operator's global configuration only: no inherited
# custom config path or inline config, no project configuration, plugins or
# instructions, and no skills from .claude or .agents.
isolate_opencode_project_config() {
  unset OPENCODE_CONFIG
  unset OPENCODE_CONFIG_DIR
  unset OPENCODE_CONFIG_CONTENT
  export OPENCODE_DISABLE_PROJECT_CONFIG=1
  export OPENCODE_DISABLE_EXTERNAL_SKILLS=1
}

# Deadline for each opencode capability probe, in tenths of a second.
OPENCODE_PROBE_TIMEOUT_TENTHS=100
opencode_probe_pid=''
opencode_probe_output=''

stop_opencode_probe() {
  if [[ -n "$opencode_probe_pid" ]]; then
    kill -KILL -- "-$opencode_probe_pid" 2>/dev/null || true
    wait "$opencode_probe_pid" 2>/dev/null || true
    opencode_probe_pid=''
  fi
  if [[ -n "$opencode_probe_output" ]]; then
    rm -f -- "$opencode_probe_output"
    opencode_probe_output=''
  fi
}

# run_opencode_probe <opencode-bin> [args...]
# Runs a short informational command from / (never from a worktree) in its own
# process group, capturing its output in the opencode_probe_output file. A
# probe still running at the deadline is killed with its process group and
# reported as status 124.
run_opencode_probe() {
  local ticks=0 status=0
  stop_opencode_probe
  opencode_probe_output=$(mktemp "${TMPDIR:-/tmp}/agent-opencode-probe.XXXXXX") || return 2
  set -m
  (cd / && exec "$@") > "$opencode_probe_output" 2>&1 < /dev/null &
  opencode_probe_pid=$!
  set +m
  while kill -0 "$opencode_probe_pid" 2>/dev/null; do
    if ((ticks >= OPENCODE_PROBE_TIMEOUT_TENTHS)); then
      stop_opencode_probe
      printf 'opencode probe "%s" did not finish within %s seconds; killed it.\n' \
        "$*" "$((OPENCODE_PROBE_TIMEOUT_TENTHS / 10))" >&2
      return 124
    fi
    sleep 0.1
    ticks=$((ticks + 1))
  done
  wait "$opencode_probe_pid" || status=$?
  opencode_probe_pid=''
  return "$status"
}

# Only an option declaration counts: a help line whose leading option list
# (after indentation, with optional aliases) names --pure and is followed by
# the description column or the end of the line. A description or migration
# note that merely mentions --pure does not.
opencode_help_declares_pure() {
  local line alias='-{1,2}[[:alnum:]][[:alnum:]-]*'
  local declaration="^[[:space:]]*(${alias},[[:space:]]*)*--pure(,[[:space:]]*${alias})*([[:space:]]{2,}|"$'\t'"|[[:space:]]*\$)"
  while IFS= read -r line; do
    [[ "$line" =~ $declaration ]] && return 0
  done <<<"$1"
  return 1
}

# require_opencode_run_pure <opencode-bin>
# The opencode launchers run `opencode run --pure`, which skips external
# plugins; together with isolate_opencode_project_config it is their isolation.
# opencode added the flag in v1.3.4 and removed it in 2.x, which also moved
# `run` onto a shared background service the launcher's environment does not
# reach. Refuse before starting a session unless `run --help` declares --pure.
# A probe that fails or outlives its deadline counts as unsupported.
require_opencode_run_pure() {
  local opencode_bin=$1 run_help='' version='' supported='false'

  trap 'stop_opencode_probe; exit 129' HUP
  trap 'stop_opencode_probe; exit 130' INT
  trap 'stop_opencode_probe; exit 143' TERM
  if run_opencode_probe "$opencode_bin" run --help; then
    run_help=$(< "$opencode_probe_output")
    if opencode_help_declares_pure "$run_help"; then
      supported='true'
    fi
  fi
  if [[ "$supported" == 'false' ]] && run_opencode_probe "$opencode_bin" --version; then
    version=$(< "$opencode_probe_output")
  fi
  stop_opencode_probe
  trap - HUP INT TERM

  [[ "$supported" == 'true' ]] && return 0
  version=${version%%$'\n'*}
  version=${version#opencode }
  printf 'opencode %s at %s does not support "opencode run --pure", which this launcher requires to keep worktree configuration and plugins out.\n' \
    "${version:-(unknown version)}" "$opencode_bin" >&2
  printf 'Install an opencode release that supports it (v1.3.4 or later in the 1.x line; 2.x removed the flag) and point OPENCODE_BIN at it.\n' >&2
  return 2
}
