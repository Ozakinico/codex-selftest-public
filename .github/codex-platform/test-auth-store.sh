#!/usr/bin/env bash
# test-auth-store.sh — local/CI test of auth-store.sh against a bare repo (DUMMY data only)
# shellcheck disable=SC2015,SC2009
set -euo pipefail
S="$(cd "$(dirname "$0")" && pwd)/auth-store.sh"
T="$(mktemp -d)"; trap 'rm -rf "$T"' EXIT
export STORE_REMOTE="${1:-$T/remote.git}"
STORE_REF="${CODEX_STORE_REF:-refs/codex-auth/store}"; LOCK_REF="${CODEX_LOCK_REF:-refs/codex-auth/lock}"
rawgit() { # git with the same env-based credential helper as auth-store.sh
  # shellcheck disable=SC2016
  git -c credential.helper= -c 'credential.helper=!f() { echo username=x-access-token; echo "password=$GH_TOKEN"; }; f' "$@"
}
cleanup() {
  local g; g="$(mktemp -d)"; git init -q --bare "$g"
  for r in "$STORE_REF" "$LOCK_REF"; do GIT_DIR="$g" rawgit push -q "$STORE_REMOTE" ":$r" >/dev/null 2>&1 || true; done
  rm -rf "$g" "$T"
}
case "$STORE_REMOTE" in
  /*) git init -q --bare "$STORE_REMOTE" ;;
  *) [ "$STORE_REF" != refs/codex-auth/store ] || { echo "refuse to test against the production ref on a remote"; exit 2; }
     trap cleanup EXIT; cleanup; mkdir -p "$T" ;;
esac
CODEX_STORE_KEY="dummy-$(head -c 16 /dev/urandom | od -An -tx1 | tr -d ' \n')"; export CODEX_STORE_KEY
pass=0; fail=0
ok() { echo "PASS $1"; pass=$((pass+1)); }
ng() { echo "FAIL $1"; fail=$((fail+1)); }
echo '{"auth_mode":"chatgpt","tokens":{"refresh_token":"DUMMY1","access_token":"A1"}}' > "$T/a1.json"
echo '{"auth_mode":"chatgpt","tokens":{"refresh_token":"DUMMY2","access_token":"A2"}}' > "$T/a2.json"

# 1 get on empty store -> absent (exit 6)
set +e; bash "$S" get "$T/x.json" >/dev/null; rc=$?; set -e
[ "$rc" = 6 ] && ok "get absent -> 6" || ng "get absent rc=$rc"
# 2 put create-only, then get round-trip
s1=$(bash "$S" put "$T/a1.json" absent 1)
read -r sha gen < <(bash "$S" get "$T/r1.json")
[ "$sha" = "$s1" ] && [ "$gen" = 1 ] && cmp -s "$T/a1.json" "$T/r1.json" && ok "put/get round-trip" || ng "round-trip"
# 3 CAS: put with stale expected sha must fail (exit 4)
s2=$(bash "$S" put "$T/a2.json" "$s1" 2)
set +e; bash "$S" put "$T/a1.json" "$s1" 3 2>/dev/null; rc=$?; set -e
[ "$rc" = 4 ] && ok "stale CAS rejected" || ng "stale CAS rc=$rc"
set +e; bash "$S" put "$T/a1.json" absent 1 2>/dev/null; rc=$?; set -e
[ "$rc" = 4 ] && ok "create-only on existing rejected" || ng "create-only rc=$rc"
read -r sha gen < <(bash "$S" get "$T/r2.json")
[ "$sha" = "$s2" ] && [ "$gen" = 2 ] && cmp -s "$T/a2.json" "$T/r2.json" && ok "latest generation wins" || ng "latest"
# 4 wrong key -> integrity failure (exit 5)
set +e; CODEX_STORE_KEY=wrong bash "$S" get "$T/r3.json" 2>/dev/null; rc=$?; set -e
[ "$rc" = 5 ] && ok "wrong key rejected" || ng "wrong key rc=$rc"
# 5 mutual exclusion: two acquirers, second must time out while first holds
l1=$(bash "$S" acquire runA 600 5)
set +e; bash "$S" acquire runB 600 8 2>/dev/null; rc=$?; set -e
[ "$rc" = 3 ] && ok "second acquirer blocked (timeout)" || ng "mutex rc=$rc"
# 6 release by non-owner (wrong sha) fails; owner release works; then B acquires
set +e; bash "$S" release 0000000000000000000000000000000000000000 2>/dev/null; rc=$?; set -e
[ "$rc" = 4 ] && ok "foreign release rejected" || ng "foreign release rc=$rc"
bash "$S" release "$l1" && ok "owner release" || ng "owner release"
l2=$(bash "$S" acquire runB 600 10) && ok "acquire after release" || ng "acquire after release"
bash "$S" release "$l2"
# 7 stale lock takeover: TTL 1s, wait, other acquirer steals
l3=$(bash "$S" acquire runC 1 5); sleep 3
l4=$(bash "$S" acquire runD 600 20 2>/dev/null) && [ "$l4" != "$l3" ] && ok "stale lock taken over" || ng "stale takeover"
set +e; bash "$S" release "$l3" 2>/dev/null; rc=$?; set -e
[ "$rc" = 4 ] && ok "old owner cannot release stolen lock" || ng "old owner release rc=$rc"
bash "$S" release "$l4"
# 8 race: 4 parallel acquirers, each holds 2s, verify they never overlap
: > "$T/log"
for i in 1 2 3 4; do
  ( l=$(bash "$S" acquire "p$i" 600 120); echo "start $i $(date +%s%N)" >> "$T/log"; sleep 2
    echo "end $i $(date +%s%N)" >> "$T/log"; bash "$S" release "$l" ) &
done; wait
overlap=$(sort -k3 -n "$T/log" | awk '$1=="start"{if(open){bad=1}; open=1} $1=="end"{open=0} END{print bad+0}')
[ "$(grep -c start "$T/log")" = 4 ] && [ "$overlap" = 0 ] && ok "4 parallel acquirers serialized" || ng "parallel overlap=$overlap"
# 9 key never in argv: scan ps during a put
( while :; do ps -eo args 2>/dev/null | grep -F "$CODEX_STORE_KEY" | grep -v grep; sleep 0.05; done ) > "$T/ps" 2>/dev/null &
watcher=$!; bash "$S" put "$T/a1.json" "$(bash "$S" get "$T/cur.json" | cut -d' ' -f1)" 3 >/dev/null; kill "$watcher" 2>/dev/null || true
[ ! -s "$T/ps" ] && ok "key not visible in process args" || ng "key leaked to argv"
echo "RESULT pass=$pass fail=$fail"
[ "$fail" -eq 0 ]
