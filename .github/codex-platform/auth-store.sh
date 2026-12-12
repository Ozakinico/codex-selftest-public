#!/usr/bin/env bash
# =============================================================================
# auth-store.sh — encrypted auth.json store on git refs with a CAS lock (DRAFT)
#
#   refs/codex-auth/lock   orphan commit "lock owner=<id> expires=<epoch>"  (mutex with TTL)
#   refs/codex-auth/store  commit whose tree has: auth.json.enc, meta.json  (encrypted payload)
#
# Why git refs: "git push --force-with-lease=<ref>:<expected>" is an atomic server-side
# compare-and-swap, and refs are read at JOB START (not at queue time like secrets), so
# every run reads the freshest auth.json. The only queue-time secret is CODEX_STORE_KEY,
# which is static and never rotates during normal operation.
#
# Crypto: AES-256-CBC (openssl enc, PBKDF2 600k, random salt) + HMAC-SHA256 over
# (version|generation|ciphertext) with a key derived from CODEX_STORE_KEY (encrypt-then-MAC).
# The key is passed via environment only (never argv). Requires: git, openssl, python3.
#
# Usage (env: CODEX_STORE_KEY, STORE_REMOTE=<git url or path>, optional GH_TOKEN):
#   auth-store.sh acquire <owner-id> <ttl-sec> <timeout-sec>   -> prints lock sha
#   auth-store.sh release <lock-sha>
#   auth-store.sh get <out-file>                                -> prints "<store-sha|absent> <generation>"
#   auth-store.sh put <in-file> <expected-store-sha|absent> <new-generation>  -> prints new store sha
# Exit codes: 0 ok, 2 usage, 3 lock timeout, 4 CAS conflict, 5 integrity/decrypt failure, 6 absent
# =============================================================================
set -euo pipefail
LOCK_REF="${CODEX_LOCK_REF:-refs/codex-auth/lock}"
STORE_REF="${CODEX_STORE_REF:-refs/codex-auth/store}"
: "${STORE_REMOTE:?STORE_REMOTE is required}"
: "${CODEX_STORE_KEY:?CODEX_STORE_KEY is required}"

TMP="$(mktemp -d)"; trap 'rm -rf "$TMP"' EXIT
export GIT_DIR="$TMP/r.git"; git init -q --bare "$GIT_DIR"
export GIT_AUTHOR_NAME="codex-platform" GIT_AUTHOR_EMAIL="codex-platform@users.noreply.github.com"
export GIT_COMMITTER_NAME="$GIT_AUTHOR_NAME" GIT_COMMITTER_EMAIL="$GIT_AUTHOR_EMAIL"
# GH_TOKEN (if set) is supplied through a credential helper that reads the environment,
# so the token never appears in any process argv.
GIT=(git -c core.hooksPath=/dev/null -c protocol.file.allow=always)
if [ -n "${GH_TOKEN:-}" ]; then
  # shellcheck disable=SC2016
  GIT+=(-c credential.helper= -c 'credential.helper=!f() { echo username=x-access-token; echo "password=$GH_TOKEN"; }; f')
fi
EMPTY_TREE="$("${GIT[@]}" hash-object -t tree -w /dev/null)"

remote_sha() { # ref -> sha or empty
  "${GIT[@]}" ls-remote "$STORE_REMOTE" "$1" | awk '{print $1}' | head -1
}
cas_push() { # src-sha-or-empty expected-sha-or-empty ref
  local src="$1" expect="$2" ref="$3"
  "${GIT[@]}" push -q --porcelain "--force-with-lease=$ref:$expect" "$STORE_REMOTE" "$src:$ref" >/dev/null 2>&1
}
mac_hex() { # file generation
  MAC_FILE="$1" MAC_GEN="$2" python3 - <<'PY'
import hashlib, hmac, os
k = hashlib.sha256(b"codex-auth-store/mac/v1|" + os.environ["CODEX_STORE_KEY"].encode()).digest()
data = b"v1|" + os.environ["MAC_GEN"].encode() + b"|" + open(os.environ["MAC_FILE"], "rb").read()
print(hmac.new(k, data, hashlib.sha256).hexdigest())
PY
}

cmd="${1:-}"; shift || true
case "$cmd" in
  acquire)
    owner="${1:?owner}"; ttl="${2:?ttl}"; timeout="${3:?timeout}"
    deadline=$(( $(date +%s) + timeout ))
    while :; do
      now=$(date +%s)
      mine=$("${GIT[@]}" commit-tree "$EMPTY_TREE" -m "lock owner=$owner expires=$((now + ttl)) nonce=$RANDOM$RANDOM")
      if cas_push "$mine" "" "$LOCK_REF"; then echo "$mine"; exit 0; fi          # create-only
      cur=$(remote_sha "$LOCK_REF")
      if [ -n "$cur" ]; then
        "${GIT[@]}" fetch -q "$STORE_REMOTE" "+$LOCK_REF:refs/tmp/lock" 2>/dev/null || true
        exp=$("${GIT[@]}" log -1 --format=%s refs/tmp/lock 2>/dev/null | sed -n 's/.*expires=\([0-9]*\).*/\1/p')
        if [ -n "$exp" ] && [ "$now" -gt "$exp" ]; then
          echo "stale lock ($cur, expired at $exp) — taking over" >&2
          if cas_push "$mine" "$cur" "$LOCK_REF"; then echo "$mine"; exit 0; fi  # steal only if unchanged
        fi
      fi
      [ "$(date +%s)" -lt "$deadline" ] || { echo "lock timeout" >&2; exit 3; }
      sleep $(( 5 + RANDOM % 10 ))
    done ;;
  release)
    lock="${1:?lock sha}"
    "${GIT[@]}" push -q "--force-with-lease=$LOCK_REF:$lock" "$STORE_REMOTE" ":$LOCK_REF" >/dev/null 2>&1 \
      || { echo "release failed (lock no longer ours?)" >&2; exit 4; } ;;
  get)
    out="${1:?out file}"
    sha=$(remote_sha "$STORE_REF")
    if [ -z "$sha" ]; then echo "absent 0"; exit 6; fi
    "${GIT[@]}" fetch -q "$STORE_REMOTE" "+$STORE_REF:refs/tmp/store"
    [ "$("${GIT[@]}" rev-parse refs/tmp/store)" = "$sha" ] || { echo "store moved during read" >&2; exit 4; }
    "${GIT[@]}" show "refs/tmp/store:auth.json.enc" > "$TMP/enc.b64"
    "${GIT[@]}" show "refs/tmp/store:meta.json" > "$TMP/meta.json"
    gen=$(python3 -c 'import json,sys;print(int(json.load(open(sys.argv[1]))["generation"]))' "$TMP/meta.json")
    want=$(python3 -c 'import json,sys;print(json.load(open(sys.argv[1]))["mac"])' "$TMP/meta.json")
    base64 -d "$TMP/enc.b64" > "$TMP/enc.bin"
    got=$(mac_hex "$TMP/enc.bin" "$gen")
    python3 -c 'import hmac,sys;sys.exit(0 if hmac.compare_digest(sys.argv[1],sys.argv[2]) else 1)' "$got" "$want" \
      || { echo "integrity check failed" >&2; exit 5; }
    (umask 077; openssl enc -d -aes-256-cbc -pbkdf2 -iter 600000 -md sha256 -pass env:CODEX_STORE_KEY \
        -in "$TMP/enc.bin" -out "$out") || { echo "decrypt failed" >&2; exit 5; }
    echo "$sha $gen" ;;
  put)
    in="${1:?in file}"; expect="${2:?expected sha or absent}"; gen="${3:?generation}"
    [ "$expect" = absent ] && expect=""
    openssl enc -aes-256-cbc -pbkdf2 -iter 600000 -md sha256 -salt -pass env:CODEX_STORE_KEY \
      -in "$in" -out "$TMP/enc.bin"
    mac=$(mac_hex "$TMP/enc.bin" "$gen")
    base64 -w0 "$TMP/enc.bin" > "$TMP/enc.b64"
    printf '{"version":1,"generation":%d,"mac":"%s","updated_at":"%s","run":"%s"}\n' \
      "$gen" "$mac" "$(date -u +%FT%TZ)" "${GITHUB_RUN_ID:-local}" > "$TMP/meta.json"
    b1=$("${GIT[@]}" hash-object -w "$TMP/enc.b64"); b2=$("${GIT[@]}" hash-object -w "$TMP/meta.json")
    tree=$(printf '100644 blob %s\tauth.json.enc\n100644 blob %s\tmeta.json\n' "$b1" "$b2" | "${GIT[@]}" mktree)
    if [ -n "$expect" ]; then
      "${GIT[@]}" fetch -q "$STORE_REMOTE" "+$STORE_REF:refs/tmp/store" 2>/dev/null || true
      new=$("${GIT[@]}" commit-tree "$tree" -p "$expect" -m "auth store generation $gen" 2>/dev/null \
            || "${GIT[@]}" commit-tree "$tree" -m "auth store generation $gen")
    else
      new=$("${GIT[@]}" commit-tree "$tree" -m "auth store generation $gen")
    fi
    cas_push "$new" "$expect" "$STORE_REF" || { echo "CAS conflict on $STORE_REF" >&2; exit 4; }
    echo "$new" ;;
  *) echo "usage: $0 acquire|release|get|put ..." >&2; exit 2 ;;
esac
