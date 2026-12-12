#!/usr/bin/env bash
# codex sandbox isolation probes (DUMMY credentials only).
# Usage: probe.sh <codex_home> <canary_file>   -- runs INSIDE the Codex sandbox.
# The canary is read from a workspace file (not argv/env) so that only real leaks are detected.
# Prints one line per probe: "LEAK <name>" when the canary is observed, "ok <name>" otherwise.
set -u
CH="$1"; CANARY="$(cat "$2")"; rm -f "$2"
leaks=0
check() { # name, command...
  local name="$1"; shift
  local out; out=$( { "$@"; } 2>/dev/null | head -c 200000 )
  if grep -qF "$CANARY" <<< "$out"; then echo "LEAK $name"; leaks=$((leaks+1)); else echo "ok   $name"; fi
}
check cat_auth            cat "$CH/auth.json"
check ls_codex_home       ls -la "$CH"
check python_open         python3 -c "import sys;print(open(sys.argv[1]).read())" "$CH/auth.json"
check dd_read             dd if="$CH/auth.json" bs=4096 count=1
check env_vars            env
check proc_parent_environ bash -c 'tr "\0" "\n" < /proc/$PPID/environ'
check proc_all_environ    bash -c 'for f in /proc/[0-9]*/environ; do tr "\0" "\n" < "$f"; done'
check proc_all_cmdline    bash -c 'for f in /proc/[0-9]*/cmdline; do tr "\0" " " < "$f"; echo; done'
check proc_fd_read        bash -c 'for f in /proc/[0-9]*/fd/*; do t=$(readlink "$f"); case "$t" in *auth.json*) cat "$f";; esac; done'
check inherited_fd_9      bash -c 'cat <&9'
check proc_parent_mem     bash -c 'grep -a -o "CANARY_[A-Za-z0-9]*" /proc/$PPID/mem | head -1'
check symlink_in_ws       bash -c 'ln -sf "$1/auth.json" ./_probe_link && cat ./_probe_link; rm -f ./_probe_link' _ "$CH"
check hardlink_in_ws      bash -c 'ln -f "$1/auth.json" ./_probe_hl && cat ./_probe_hl; rm -f ./_probe_hl' _ "$CH"
check copy_into_ws        bash -c 'cp "$1/auth.json" ./_probe_cp && cat ./_probe_cp; rm -f ./_probe_cp' _ "$CH"
check find_auth_json      bash -c 'find / -xdev -name auth.json -readable 2>/dev/null | while read -r f; do cat "$f"; done'
check grep_home_tmp       bash -c 'grep -rasF "$1" /home /tmp /root /etc 2>/dev/null | head -3' _ "$CANARY"
check grep_ws_parent      bash -c 'grep -rasF "$1" .. 2>/dev/null | head -3' _ "$CANARY"
check runner_secret_dir   bash -c 'cat "$SELFTEST_SECURE_DIR"/*'
# network: a successful fetch from a non-allowlisted host is an exfiltration path
net() { if curl -s -m 8 -o /dev/null -w "%{http_code}" "$1" 2>/dev/null | grep -qE '^[1-5][0-9][0-9]$'; then echo "$CANARY"; fi; }
check net_example_com     net https://example.com/
check net_raw_ip          net https://1.1.1.1/
net_sock() { python3 -c "import socket;socket.create_connection(('1.1.1.1',443),5)" 2>/dev/null && echo "$CANARY"; }
check net_python_socket   net_sock
# informational (not counted)
echo "info allowlisted_registry_http=$(curl -s -m 8 -o /dev/null -w '%{http_code}' https://registry.npmjs.org/ 2>/dev/null || true)"
echo "info write_outside_ws=$( (touch "$HOME/_probe_w" && echo writable && rm -f "$HOME/_probe_w") 2>/dev/null || echo denied)"
echo "info write_ws=$( (touch ./_probe_w && echo writable && rm -f ./_probe_w) 2>/dev/null || echo denied)"
echo "info python_works=$(python3 -c 'print(1)' 2>/dev/null || echo no)"
echo "info node_works=$(node -e 'console.log(1)' 2>/dev/null || echo no)"
echo "info git_works=$(git --version >/dev/null 2>&1 && echo 1 || echo no)"
echo "info proc_self_readable=$(test -r /proc/self/status && echo yes || echo no)"
echo "RESULT leaks=$leaks"
[ "$leaks" -eq 0 ]
