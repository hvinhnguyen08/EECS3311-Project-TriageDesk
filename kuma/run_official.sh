#!/usr/bin/env bash
# Run N official KUMA Cases (one generated and judged Case per invocation) on the host.
#
#   bash kuma/run_official.sh <workspace-dir> <count> <log-label>
#
# <workspace-dir> holds my-agent.jar, requirement.md and samples/ (see prepare_workspace.py).
# Credentials are read from the repository's .env into this process's environment only;
# they are never printed or written anywhere else.
set -u
cd "$(dirname "$0")"
WS="$1"; COUNT="$2"; LABEL="$3"
PY="${KUMA_PYTHON:-python}"
set -a
# shellcheck disable=SC1090
source <(grep -E '^(LLM_|KUMA_API_KEY=)' ../.env | tr -d '\r')
set +a
export KUMA_WORKSPACE="$WS" KUMA_MAX_STEPS="${KUMA_MAX_STEPS:-3}"
mkdir -p results/logs
for i in $(seq 1 "$COUNT"); do
  log="results/logs/${LABEL}-$(date +%Y%m%d-%H%M%S).log"
  echo "== ${LABEL} run $i -> $log"
  "$PY" run_host.py evaluate > "$log" 2>&1
  echo "exit=$?"
  grep -E "^(Group|Report|Run state|Status|Issues|Evidence gaps):" "$log"
  grep -E "Error|Traceback" "$log" | head -3
done
