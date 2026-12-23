#!/usr/bin/env bash

set -euo pipefail

usage() {
  printf '%s\n' \
    'Usage: dispatch-agent.sh --worktree ABS_PATH --prompt-file ABS_PATH' \
    '                         --effort low|medium|high|xhigh|max' \
    '                         [--fast]' \
    '                         [--allow-agent-config-changes]' \
    "                         [--model 'claude-opus-5-6[1m]'|'opus[1m]']" >&2
}

worktree=''
allow_config_changes='false'
prompt_file=''
effort=''
fast='false'
model='claude-opus-5-6[1m]'

while (($#)); do
  case "$1" in
    --worktree)
      if (($# < 2)); then
        printf 'Missing value for --worktree\n' >&2
        usage
        exit 2
      fi
      worktree=${2-}
      shift 2
      ;;
    --prompt-file)
      if (($# < 2)); then
        printf 'Missing value for --prompt-file\n' >&2
        usage
        exit 2
      fi
      prompt_file=${2-}
      shift 2
      ;;
    --effort)
      if (($# < 2)); then
        printf 'Missing value for --effort\n' >&2
        usage
        exit 2
      fi
      effort=${2-}
      shift 2
      ;;
    --fast)
      fast='true'
      shift
      ;;
    --model)
      if (($# < 2)); then
        printf 'Missing value for --model\n' >&2
        usage
        exit 2
      fi
      model=${2-}
      shift 2
      ;;
    --allow-agent-config-changes)
      allow_config_changes='true'
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      printf 'Unknown argument: %s\n' "$1" >&2
      usage
      exit 2
      ;;
  esac
done

case "$effort" in
  low|medium|high|xhigh|max) ;;
  *)
    printf 'Invalid effort: %s\n' "${effort:-<empty>}" >&2
    usage
    exit 2
    ;;
esac

case "$model" in
  'claude-opus-5-6[1m]'|'opus[1m]') ;;
  *)
    printf 'Invalid model: %s\n' "$model" >&2
    usage
    exit 2
    ;;
esac

if [[ "$worktree" != /* || ! -d "$worktree" ]]; then
  printf 'Worktree must be an existing absolute directory: %s\n' "${worktree:-<empty>}" >&2
  exit 2
fi

if [[ "$prompt_file" != /* || ! -f "$prompt_file" ]]; then
  printf 'Prompt file must be an existing absolute file: %s\n' "${prompt_file:-<empty>}" >&2
  exit 2
fi

script_dir=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd -P)
# shellcheck source=../../_lib/resolve-agent-bin.sh
. "$script_dir/../../_lib/resolve-agent-bin.sh"
# shellcheck source=../../_lib/worktree-isolation.sh
. "$script_dir/../../_lib/worktree-isolation.sh"

claude_bin=$(resolve_agent_bin claude CLAUDE_BIN \
  "${HOME}/.local/bin/claude" \
  /opt/homebrew/bin/claude \
  /usr/local/bin/claude)

repo_root=$(git -C "$worktree" rev-parse --show-toplevel)
physical_worktree=$(cd "$worktree" && pwd -P)
physical_root=$(cd "$repo_root" && pwd -P)

if [[ "$physical_worktree" != "$physical_root" ]]; then
  printf 'Launch path must be the git worktree root: %s\n' "$physical_root" >&2
  exit 2
fi
require_unchanged_agent_config "$physical_root" "$allow_config_changes" || exit 2

cd "$physical_worktree"

unset CLAUDE_CODE_EFFORT_LEVEL
unset CLAUDE_CODE_DISABLE_1M_CONTEXT
unset CLAUDE_CODE_DISABLE_THINKING
unset MAX_THINKING_TOKENS

fast_settings='{"fastMode":false}'
if [[ "$fast" == 'true' ]]; then
  fast_settings='{"fastMode":true}'
fi

printf '[opus-agents] dispatch model=%s effort=%s fast=%s worktree=%s bin=%s\n' \
  "$model" "$effort" "$fast" "$physical_worktree" "$claude_bin" >&2

# --setting-sources '': no user, project or local settings, so no hooks, plugins,
#   skills, permissions or CLAUDE.md from the worktree; --settings still applies.
# --strict-mcp-config:  no MCP servers from .mcp.json or any other configuration.
exec "$claude_bin" -p \
  --model "$model" \
  --effort "$effort" \
  --setting-sources '' \
  --strict-mcp-config \
  --settings "$fast_settings" \
  --permission-mode bypassPermissions \
  --output-format text \
  --verbose \
  < "$prompt_file"
