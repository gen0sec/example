# axon: scan detection with a snippet pipeline

Tag port scans and sweeps, outgoing and incoming, with a pipeline of short Lua
files that count over time windows in shared dictionaries. Needs Synapse
0.8.10 or later, **built with the `axon` cargo feature**, and with
`amygdala-reactor` (in the standard packages), on Linux. For one snippet
file and named expressions, start with [axon-flow](../axon-flow/).

The pipeline (`files:` in `config.yaml`) runs these files in order on every
flow the smart firewall evaluated:

| File | Tag | When |
|---|---|---|
| `00_common.lua` | none | Works out once per flow whether it is a client's opening SYN, and whether it goes from home to outside or from outside to home, and hands that to the other stages in `axon.stash` |
| `10_outbound_portscan.lua` | `outbound-portscan` | One home host opens connections to 25+ ports of one outside host within 10 minutes (a vertical scan) |
| `20_outbound_sweep.lua` | `outbound-sweep` | One home host opens connections to one port on 40+ outside hosts within 10 minutes (a horizontal scan). Web, DNS, mail, time, push and VPN ports are left out |
| `30_inbound_subnet_scan.lua` | `inbound-subnet-scan` | 3+ addresses of one outside /24 probe 15+ ports of your network within an hour. Internet-wide scanners spread a scan over many addresses, each touching a few ports, so no single address reaches a per-source rule |

Each tag is given once per pair, port or /24 per hour (six hours for the /24),
so a long scan is one entry, not one per connection.

Things to know:

- **Home and outside** come from `ids.address_vars.HOME_NET`. Put all your
  networks there, public addresses included. The IDS does not have to be on.
- **A pipeline is one snippet in stages.** The files share one Lua VM, one time
  limit and one error budget. Tags add up in order; an error in any stage
  leaves the flow unannotated. At most 16 files.
- **`axon.stash`** is a table that lives for one flow and is shared by its
  stages. Use it to work something out once (here, the direction).
- **Shared dictionaries** (`snippet.shared_dicts`) keep counts across flows.
  `add` writes a key only when it is not there yet, so "a port not seen for
  this pair" is one call. `incr` counts, and the key keeps the expiry it got
  when it was created, so a window runs from its first event. `entries` is a
  number of keys; a full dictionary drops its least recently used keys first.
  The dictionaries live in the process: a restart empties them, a reload
  (`SIGHUP`) keeps them.
- **Thresholds** are the constants at the top of each file. Change them there.
- **Every stage only tags.** A tag is an `axon:<tag>` log entry next to the
  smart firewall's matches, in `events.log` and the CEF output. The stages also
  log one line with the numbers behind a tag, such as
  `outbound-portscan 10.0.0.5>198.51.100.1 ports=25`, to the application log.
  To block, see [axon-threat-block](../axon-threat-block/).

The privileges, kernel and interface settings are those of the
[smart-firewall](../smart-firewall/) set, which this config is based on.

## Test

`test.sh` runs this set's `ids:` and `snippet:` blocks on live captured
traffic:

```sh
sudo SYNAPSE_BIN=/path/to/synapse ./test.sh   # "ok" or "FAIL" per check, exit 1 if any fails
```

It needs root, `ip`, `python3` and `tcpdump` (the agent compiles its
AF_PACKET filter with `tcpdump -dd`), and a Synapse built with `axon`. It
makes two network namespaces joined by a veth pair and runs the agent in one,
with AF_PACKET capture and `firewall.mode: none`. From the other it runs each
scan and a control that must not be tagged:

| Traffic | Expected |
|---|---|
| 10.0.0.5 to 30 ports of 198.51.100.1 | one `outbound-portscan` |
| 10.0.0.5 to 20 ports of 198.51.100.2 | no tag |
| 10.0.0.5 to port 2222 on 50 hosts | one `outbound-sweep` |
| 10.0.0.5 to port 443 on the same 50 hosts | no tag |
| five addresses of 203.0.113.0/24, 20 ports in all, then two more addresses on 10 more ports | one `inbound-subnet-scan` |
| five addresses of 198.18.0.0/24, 10 ports in all | no tag |

The host's interfaces and firewall are not touched, and the namespaces are
removed when it ends.

To see the test fail, change `local PORTS = 25` to `local PORTS = 35` in
`10_outbound_portscan.lua` and run it again.
