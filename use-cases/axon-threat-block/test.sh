#!/bin/sh
# Check threat_block.lua on live captured traffic. Exit 1 if any check fails.
#   sudo SYNAPSE_BIN=/path/to/synapse ./test.sh
#
# Needs root, ip (iproute2), python3 and tcpdump (the agent compiles its
# AF_PACKET filter with `tcpdump -dd`). Everything runs in two network
# namespaces made for the run and joined by a veth pair: the agent captures
# on its end with AF_PACKET and `firewall.mode: none`, so the host's
# interfaces and firewall are not touched, and a block is recorded, not
# enforced. The namespaces are removed on exit. The agent runs this set's
# `ids:` and `snippet:` blocks as they are, with test/threat.mmdb as its
# threat database (198.18.0.0/24 scored 70, 198.19.0.0/24 scored 95). The
# sources are in the benchmarking range (RFC 2544), not a documentation range:
# Synapse never bans a documentation, private or CGNAT address.
set -u
cd "$(dirname "$0")" || exit 2
here=$(pwd)
bin=${SYNAPSE_BIN:-synapse}
bin=$(command -v "$bin") || { echo "error: synapse binary not found; set SYNAPSE_BIN" >&2; exit 2; }
[ "$(id -u)" -eq 0 ] || { echo "error: run as root (AF_PACKET capture and network namespaces)" >&2; exit 2; }
for t in ip python3 tcpdump; do command -v $t >/dev/null || { echo "error: $t is required" >&2; exit 2; }; done

id=$$
cli=axt-cli-$id srv=axt-srv-$id vc=axtc$id vs=axts$id
work=$(mktemp -d) || exit 2
apid=''
cleanup() {
  if [ -n "$apid" ] && [ "$apid" -gt 1 ] && kill -0 "$apid" 2>/dev/null; then
    kill -TERM "$apid"; sleep 1
    kill -0 "$apid" 2>/dev/null && kill -KILL "$apid"
  fi
  ip netns del "$cli" 2>/dev/null
  ip netns del "$srv" 2>/dev/null
  rm -rf -- "${work:?}"
}
trap cleanup EXIT INT TERM

# --- two namespaces: outside sources in the client, a home target (10.0.0.1)
# in the server
ip netns add "$cli" && ip netns add "$srv" && ip link add "$vc" type veth peer name "$vs" || exit 2
ip link set "$vc" netns "$cli" && ip link set "$vs" netns "$srv" || exit 2
for a in 198.18.0.5 198.18.0.6 198.19.0.5 198.19.1.5; do ip -n "$cli" addr add $a/32 dev "$vc"; done
ip -n "$srv" addr add 10.0.0.1/24 dev "$vs"
for n in "$cli" "$srv"; do ip -n "$n" link set lo up; done
ip -n "$cli" link set "$vc" up
ip -n "$srv" link set "$vs" up
ip -n "$cli" route add 10.0.0.0/24 dev "$vc"
for net in 198.18.0.0/15; do ip -n "$srv" route add $net dev "$vs"; done

# --- the agent: this set's ids: and snippet: blocks, captured on the veth
cp threat_block.lua test/threat.mmdb "$work"/
chmod 644 "$work/threat_block.lua"
{
  cat <<EOF
mode: agent
multi_thread: false
network: { iface: "$vs", ip_version: ipv4 }
firewall: { mode: none }
capture: { enabled: true, mode: af_packet, interface: "$vs" }
daemon: { enabled: false, event_socket: "$work/event.sock", control_socket: "$work/control.sock" }
logging: { level: info, file_logging_enabled: true, log_directory: "$work/logs", events_log_format: json }
platform:
  api_key: test-key
  base_url: "http://127.0.0.1:9"
  threat: { enabled: true, path: "$work/threat.mmdb" }
EOF
  sed -n '/^ids:/,/^$/p' "$here/config.yaml"
  sed -n '/^snippet:/,$p' "$here/config.yaml"
} > "$work/config.yaml"
(cd "$work" && exec ip netns exec "$srv" "$bin" -c config.yaml --firewall-mode none >"$work/agent.out" 2>&1) &
apid=$!

logs() { cat "$work/agent.out" "$work"/logs/*.log 2>/dev/null; }
i=0
until logs | grep -q "AF_PACKET capture thread running on '$vs'"; do
  i=$((i + 1))
  [ $i -le 60 ] || { echo "FAIL the capture did not start"; logs | tail -20; exit 1; }
  sleep 1
done

# syn SRC PORT...: one connection attempt to 10.0.0.1 per port, closed at once.
syn() {
  ip netns exec "$cli" python3 -I - "$@" <<'EOF'
import socket, sys
src, ports = sys.argv[1], sys.argv[2:]
for p in ports:
    s = socket.socket(); s.bind((src, 0)); s.settimeout(1)
    try: s.connect(("10.0.0.1", int(p)))
    except OSError: pass
    s.close()
EOF
}
syn 198.18.0.5 $(seq 3001 3015)    # score 70, 15 ports: blocked from the 10th port
syn 198.18.0.6 $(seq 3101 3105)    # score 70, 5 ports: no evidence, not blocked
syn 198.19.0.5 $(seq 3201 3215)    # score 95: above the band, left to the policy
syn 198.19.1.5 $(seq 3301 3315)    # no score: not blocked
sleep 3

fail=0
ok()  { echo "ok   $1"; }
bad() { echo "FAIL $1"; fail=1; }
# One record per verdict in events.log (the log lines also reach stdout and
# app.log). A block carries the snippet's verdict and the ban's length; with
# `firewall.mode: none` there is no kernel backend to apply it, so its action
# reads "notice" here, where an enforcing agent writes "block".
events() { cat "$work"/logs/events.log 2>/dev/null; }
blocks() {
  events | grep -F '"rule_id":"axon:threat-suspect"' | grep -F "\"src_ip\":\"$1\"" \
    | grep -F 'snippet: block' | grep -c -F '"ban_secs":'
}

logs | grep -q "generation 1 loaded" && ok "the snippet loaded" || bad "the snippet did not load"
n=$(blocks 198.18.0.5)
[ "$n" -ge 1 ] && ok "score 70 and 10+ ports: blocked ($n flows)" || bad "198.18.0.5 was not blocked"
[ "$n" -le 6 ] && ok "no block before the 10th port" || bad "198.18.0.5 was blocked on more than its 10th to 15th port ($n)"
[ "$(logs | grep -c "threat-suspect block 198.18.0.5 score=70 why=ports")" -ge 1 ] \
  && ok "the reason is logged: score=70 why=ports" || bad "no reason line for 198.18.0.5"
[ "$(blocks 198.18.0.6)" -eq 0 ] && ok "score 70 and 5 ports: not blocked" || bad "198.18.0.6 was blocked without evidence"
[ "$(blocks 198.19.0.5)" -eq 0 ] && ok "score 95: not blocked by the snippet" || bad "198.19.0.5 (score 95) was blocked by the snippet"
[ "$(blocks 198.19.1.5)" -eq 0 ] && ok "no score: not blocked" || bad "198.19.1.5 (no score) was blocked"
logs | grep "axon\[flow\]" | grep -q -i -E "error|fail" && bad "a snippet error" || ok "no snippet error"

exit $fail
