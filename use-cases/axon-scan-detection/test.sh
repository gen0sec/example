#!/bin/sh
# Check the scan-detection pipeline on live captured traffic. Exit 1 if any
# check fails.
#   sudo SYNAPSE_BIN=/path/to/synapse ./test.sh
#
# Needs root, ip (iproute2), python3 and tcpdump (the agent compiles its
# AF_PACKET filter with `tcpdump -dd`). Everything runs in two network
# namespaces made for the run and joined by a veth pair: the agent captures
# on its end with AF_PACKET and `firewall.mode: none`, so the host's
# interfaces and firewall are not touched. The namespaces are removed on exit.
# The agent runs this set's `ids:` and `snippet:` blocks as they are:
# HOME_NET is the private ranges, so 10.0.0.0/24 is "home" and the
# documentation ranges are "outside".
set -u
cd "$(dirname "$0")" || exit 2
here=$(pwd)
bin=${SYNAPSE_BIN:-synapse}
bin=$(command -v "$bin") || { echo "error: synapse binary not found; set SYNAPSE_BIN" >&2; exit 2; }
[ "$(id -u)" -eq 0 ] || { echo "error: run as root (AF_PACKET capture and network namespaces)" >&2; exit 2; }
for t in ip python3 tcpdump; do command -v $t >/dev/null || { echo "error: $t is required" >&2; exit 2; }; done

id=$$
cli=axs-cli-$id srv=axs-srv-$id vc=axsc$id vs=axss$id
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

# --- two namespaces. The client holds the scanning addresses: a home host
# (10.0.0.5) and outside addresses in three /24s. The server holds a home
# target (10.0.0.1) and the outside hosts the home host reaches.
ip netns add "$cli" && ip netns add "$srv" && ip link add "$vc" type veth peer name "$vs" || exit 2
ip link set "$vc" netns "$cli" && ip link set "$vs" netns "$srv" || exit 2
ip -n "$cli" addr add 10.0.0.5/24 dev "$vc"
for i in 11 12 13 14 15 21 22; do ip -n "$cli" addr add 203.0.113.$i/32 dev "$vc"; done
for i in 11 12 13 14 15; do ip -n "$cli" addr add 198.18.0.$i/32 dev "$vc"; done
ip -n "$srv" addr add 10.0.0.1/24 dev "$vs"
for i in $(seq 1 59); do ip -n "$srv" addr add 198.51.100.$i/32 dev "$vs"; done
for n in "$cli" "$srv"; do ip -n "$n" link set lo up; done
ip -n "$cli" link set "$vc" up
ip -n "$srv" link set "$vs" up
ip -n "$cli" route add 198.51.100.0/24 dev "$vc"
ip -n "$srv" route add 203.0.113.0/24 dev "$vs"
ip -n "$srv" route add 198.18.0.0/24 dev "$vs"

# --- the agent: this set's ids: and snippet: blocks, captured on the veth
cp ./*.lua "$work"/
chmod 644 "$work"/*.lua
{
  cat <<EOF
mode: agent
multi_thread: false
network: { iface: "$vs", ip_version: ipv4 }
firewall: { mode: none }
capture: { enabled: true, mode: af_packet, interface: "$vs" }
daemon: { enabled: false, event_socket: "$work/event.sock", control_socket: "$work/control.sock" }
logging: { level: info, file_logging_enabled: true, log_directory: "$work/logs", events_log_format: json }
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

# syn SRC DST PORT...: one connection attempt per port, closed at once. A
# closed port answers with a reset; the agent sees the SYN either way.
syn() {
  ip netns exec "$cli" python3 -I - "$@" <<'EOF'
import socket, sys
src, dst, ports = sys.argv[1], sys.argv[2], sys.argv[3:]
for p in ports:
    s = socket.socket(); s.bind((src, 0)); s.settimeout(1)
    try: s.connect((dst, int(p)))
    except OSError: pass
    s.close()
EOF
}

# Outbound port scan: 30 ports of one outside host. Control: 20 ports of another.
syn 10.0.0.5 198.51.100.1 $(seq 1001 1030)
syn 10.0.0.5 198.51.100.2 $(seq 2001 2020)
# Outbound sweep: port 2222 on 50 outside hosts. Control: port 443 on the same hosts.
for h in $(seq 10 59); do syn 10.0.0.5 198.51.100.$h 2222; done
for h in $(seq 10 59); do syn 10.0.0.5 198.51.100.$h 443; done
# Inbound /24 scan: five addresses of 203.0.113.0/24, four ports each (20 ports).
for i in 11 12 13 14 15; do syn 203.0.113.$i 10.0.0.1 $(seq $((3000 + i * 4)) $((3003 + i * 4))); done
# Control: five addresses of 198.18.0.0/24, but 10 ports in all.
for i in 11 12 13 14 15; do syn 198.18.0.$i 10.0.0.1 $((4000 + i * 2)) $((4001 + i * 2)); done
# Two more addresses of the tagged /24 on 10 more ports: still one tag.
for i in 21 22; do syn 203.0.113.$i 10.0.0.1 $(seq 5001 5010); done
sleep 3

fail=0
ok()  { echo "ok   $1"; }
bad() { echo "FAIL $1"; fail=1; }
# One record per tag in events.log (the log lines also reach stdout and app.log).
events() { cat "$work"/logs/events.log 2>/dev/null; }
tags() { events | grep -F "\"rule_id\":\"axon:$1\"" | grep -c -F "\"src_ip\":\"$2"; }

logs | grep -q "generation 1 loaded" && ok "the pipeline loaded" || bad "the pipeline did not load"
logs | grep -q "flow_by_axon (4 stages)" && ok "four stages" || bad "the pipeline does not have four stages"

[ "$(tags outbound-portscan 10.0.0.5)" -eq 1 ] && ok "30 ports of one outside host: tagged outbound-portscan, once" \
  || bad "outbound-portscan: expected 1 tag, got $(tags outbound-portscan 10.0.0.5)"
logs | grep -q "outbound-portscan 10.0.0.5>198.51.100.2" && bad "20 ports of one host were tagged" \
  || ok "20 ports of one host: not tagged"

[ "$(tags outbound-sweep 10.0.0.5)" -eq 1 ] && ok "port 2222 on 50 outside hosts: tagged outbound-sweep, once" \
  || bad "outbound-sweep: expected 1 tag, got $(tags outbound-sweep 10.0.0.5)"
logs | grep -q "outbound-sweep 10.0.0.5:443" && bad "port 443 on 50 hosts was tagged" \
  || ok "port 443 on 50 hosts: not tagged (a common port)"

n=$(tags inbound-subnet-scan 203.0.113.)
[ "$n" -eq 1 ] && ok "five addresses of 203.0.113.0/24 on 20 ports: tagged inbound-subnet-scan, once" \
  || bad "inbound-subnet-scan for 203.0.113.0/24: expected 1 tag, got $n"
[ "$(tags inbound-subnet-scan 198.18.0.)" -gt 0 ] && bad "198.18.0.0/24 (10 ports) was tagged" \
  || ok "five addresses of 198.18.0.0/24 on 10 ports: not tagged"

events | grep -F '"rule_id":"axon:' | grep -qv -F '"action":"log"' && bad "a tag was not log only" || ok "every tag is log only"
logs | grep "axon\[flow\]" | grep -q -i -E "error|fail" && bad "a snippet error" || ok "no snippet error"

exit $fail
