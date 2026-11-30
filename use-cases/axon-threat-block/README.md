# axon: block on a threat score plus evidence

Block an outside source whose threat score is in the middle band, 50 to 89,
once it also misbehaves on your network. Needs Synapse 0.8.10 or later,
**built with the `axon` cargo feature**, with `amygdala-reactor` (in the
standard packages), on Linux, and an API key for the platform's threat
database. For a snippet that only tags, see [axon-flow](../axon-flow/).

A policy rule such as `threat.score ge 90 and threat.advice eq "block"` takes
the clear cases. Below 90, a score alone is weak evidence. `threat_block.lua`
blocks a source in that band only when it also does one of these:

| Evidence | Field | Logged as |
|---|---|---|
| An IDS alert | `axon.ctx.ids_alert_count > 0` | `why=ids` |
| A scan verdict of the traffic classifier, 50+ | `axon.ctx.ml_traffic_scan` | `why=ml-scan` |
| A brute-force verdict of the traffic classifier, 50+ | `axon.ctx.ml_traffic_bruteforce` | `why=ml-bruteforce` |
| 10+ destination ports | `axon.ctx.flow_unique_dst_ports` | `why=ports` |

Only flows from outside to home are judged (`HOME_NET` decides both), and a
flow the smart firewall already drops is left alone. The thresholds are the
constants at the top of the file.

Things to know:

- **`allow_block: true`** is what lets the snippet enforce. With it, the
  snippet's `{ action = "block", tag = "threat-suspect" }` becomes the smart
  firewall's per-address drop, a ban whose length the penalty model sets (and
  lengthens for a source that comes back). Without it the same verdict is
  recorded as a log entry, so you can run the snippet in observe mode first.
- **What is never banned:** the never-ban guard skips `HOME_NET` and the
  host's own addresses, and the ban path refuses private, CGNAT, link-local,
  documentation and other reserved ranges. An explicit smart-firewall allow
  overrides the snippet.
- **A ban drops everything from that address**, including the replies to
  connections your own hosts open to it. Block only where nothing of yours
  answers unsolicited connections from that kind of source, or keep
  `allow_block` off for a while and read what it would have blocked.
- **The record.** A block is an `axon:threat-suspect` entry in `events.log`
  and the CEF output, with action `block` and the ban length (`ban_secs`).
  The snippet also logs the reason once per source per hour, such as
  `threat-suspect block 198.18.0.5 score=70 why=ports`, to the application
  log.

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
with AF_PACKET capture and `firewall.mode: none`: a block goes through the
ban path and is recorded with its ban length, but there is no kernel backend
to apply it, so the record's action reads `notice`. The threat database is
[`test/threat.mmdb`](./test/threat.mmdb), written by
[`test/make-threat-mmdb.py`](./test/make-threat-mmdb.py):

| Source | Threat score | Ports | Expected |
|---|---|---|---|
| 198.18.0.5 | 70 | 15 | blocked from the 10th port on |
| 198.18.0.6 | 70 | 5 | not blocked: no evidence |
| 198.19.0.5 | 95 | 15 | not blocked by the snippet: above the band |
| 198.19.1.5 | none | 15 | not blocked |

The sources are in the benchmarking range (RFC 2544) rather than a
documentation range, because a documentation address is never banned. The
host's interfaces and firewall are not touched, and the namespaces are removed
when it ends.

To see the test fail, set `allow_block: false` in `config.yaml` and run it
again: the verdict is then a log entry, not a block.
