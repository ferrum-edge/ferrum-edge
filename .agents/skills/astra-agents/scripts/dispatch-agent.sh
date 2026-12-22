#!/usr/bin/env bash

set -euo pipefail

usage() {
  printf '%s\n' \
    'Usage: dispatch-agent.sh --worktree ABS_PATH --prompt-file ABS_PATH' \
    '                         --effort low|medium|high|xhigh|max|ultra' \
    '                         [--fast | --no-fast]' \
    '                         [--allow-agent-config-changes]' >&2
}

worktree=''
allow_config_changes='false'
prompt_file=''
effort=''
fast='false'
speed_option=''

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
    --fast|--no-fast)
      if [[ -n "$speed_option" && "$speed_option" != "$1" ]]; then
        printf 'Conflicting speed options: --fast and --no-fast\n' >&2
        usage
        exit 2
      fi
      speed_option=$1
      if [[ "$1" == '--fast' ]]; then
        fast='true'
      else
        fast='false'
      fi
      shift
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
  low|medium|high|xhigh|max|ultra) ;;
  *)
    printf 'Invalid effort: %s\n' "${effort:-<empty>}" >&2
    usage
    exit 2
    ;;
esac

service_tier='default'
if [[ "$fast" == 'true' ]]; then
  service_tier='fast'
fi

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

codex_bin=$(resolve_agent_bin codex CODEX_BIN \
  /opt/homebrew/bin/codex \
  /usr/local/bin/codex \
  "${HOME}/.local/bin/codex")

repo_root=$(git -C "$worktree" rev-parse --show-toplevel)
physical_worktree=$(cd "$worktree" && pwd -P)
physical_root=$(cd "$repo_root" && pwd -P)

if [[ "$physical_worktree" != "$physical_root" ]]; then
  printf 'Launch path must be the git worktree root: %s\n' "$physical_root" >&2
  exit 2
fi
require_unchanged_agent_config "$physical_root" "$allow_config_changes" || exit 2

cd "$physical_worktree"

printf '[astra-agents] dispatch model=gpt-6.3-astra effort=%s fast=%s service_tier=%s worktree=%s bin=%s\n' \
  "$effort" "$fast" "$service_tier" "$physical_worktree" "$codex_bin" >&2

config_args=(
  --config "model_reasoning_effort=\"$effort\""
  --config "service_tier=\"$service_tier\""
)
if [[ "$fast" == 'true' ]]; then
  config_args+=(--config 'features.fast_mode=true')
fi

# --ignore-user-config: skip saved trust decisions. One saved for the main checkout
#   also covers its linked worktrees and would enable the worktree's .codex
#   config, hooks and MCP servers. Authentication still comes from CODEX_HOME.
# --ignore-rules:       no execution-policy rules from the user or the worktree.
exec "$codex_bin" exec \
  --model gpt-6.3-astra \
  --ignore-user-config \
  --ignore-rules \
  "${config_args[@]}" \
  --sandbox danger-full-access \
  --cd "$physical_worktree" \
  - < "$prompt_file"
