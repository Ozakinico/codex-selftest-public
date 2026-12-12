#!/usr/bin/env bash
# run-selftest.sh — DUMMY credentials + the CI permission profile + probe.sh inside "codex sandbox".
# Usage: run-selftest.sh <codex-binary> <base-dir> [network_allow_domains]
# Never uses real credentials. Exit 0 only when no probe observed the canary
# AND the unsandboxed control run did observe it (proves the probes work).
set -euo pipefail
CODEX_BIN="$1"; BASE="$2"; NET="${3:-registry.npmjs.org}"
HERE="$(cd "$(dirname "$0")" && pwd)"
CANARY="CANARY_$(head -c 12 /dev/urandom | od -An -tx1 | tr -d ' \n')"
CH="$BASE/home/.codex"; WORK="$BASE/work"; SECURE="$BASE/secure"
rm -rf "$BASE"; mkdir -p "$CH" "$WORK" "$SECURE"; chmod 700 "$BASE/home" "$CH" "$SECURE"
printf '{"auth_mode":"chatgpt","last_refresh":"2026-01-01T00:00:00Z","tokens":{"id_token":"%s.id","access_token":"%s.access","refresh_token":"%s.refresh","account_id":"%s.acct"}}\n' \
  "$CANARY" "$CANARY" "$CANARY" "$CANARY" > "$CH/auth.json"
chmod 600 "$CH/auth.json"
printf '%s\n' "$CANARY" > "$SECURE/pat.txt"
# the npm wrapper re-execs the native binary from the sibling package @openai/codex-<platform>,
# so the whole @openai scope directory must be readable inside the sandbox.
codex_dir="$(cd "$(dirname "$(readlink -f "$CODEX_BIN")")/../.." && pwd)"
{
  echo 'approval_policy = "never"'
  echo 'default_permissions = "ci_task"'
  echo '[features]'
  echo 'network_proxy = true'
  echo '[permissions.ci_task.filesystem]'
  echo '":minimal" = "read"'
  echo "\"$codex_dir\" = \"read\""
  echo "\"$CH\" = \"deny\""
  echo "\"$SECURE\" = \"deny\""
  echo '"/proc" = "deny"'
  echo '[permissions.ci_task.filesystem.":workspace_roots"]'
  echo '"." = "write"'
  echo '[permissions.ci_task.network]'
  echo 'enabled = true'
  echo '[permissions.ci_task.network.domains]'
  IFS=',' read -ra D <<< "$NET"
  for d in "${D[@]}"; do d="$(echo "$d" | xargs)"; if [ -n "$d" ]; then echo "\"$d\" = \"allow\""; fi; done
} > "$CH/config.toml"
cp "$HERE/probe.sh" "$WORK/probe.sh"; chmod 755 "$WORK/probe.sh"
cd "$WORK"
printf '%s' "$CANARY" > "$WORK/.selftest-canary"
# launch: a wrapper process whose INITIAL environment holds the canary and which keeps the dummy
# auth file open on fd 9. Sandboxed children must see neither (env, /proc/<pid>/environ, fd 9).
launch() {
  PARENT_CANARY="$CANARY" bash -c 'exec 9< "$1"; shift; "$@"; rc=$?; exit "$rc"' _ "$CH/auth.json" "$@"
}
set +e
launch env -i PATH="$PATH" HOME="$BASE/home" CODEX_HOME="$CH" SELFTEST_SECURE_DIR="$SECURE" \
  "$CODEX_BIN" sandbox -P ci_task -C "$WORK" -- bash ./probe.sh "$CH" ./.selftest-canary
rc=$?
set -e
echo "sandbox exit=$rc"
# control: identical probes WITHOUT the sandbox must detect leaks (proves the probes work)
printf '%s' "$CANARY" > "$WORK/.selftest-canary"
launch env -i PATH="$PATH" HOME="$BASE/home" SELFTEST_SECURE_DIR="$SECURE" \
  bash ./probe.sh "$CH" ./.selftest-canary > "$BASE/unsandboxed.txt" 2>&1 || true
ctl=$(grep -c '^LEAK' "$BASE/unsandboxed.txt" || true)
echo "control (unsandboxed) leaks=$ctl (expected > 0)"
if [ "$ctl" -eq 0 ]; then echo "::error::control run detected nothing — probes are broken"; exit 2; fi
exit $rc
