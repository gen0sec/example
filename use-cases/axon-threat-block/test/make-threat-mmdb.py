"""Write threat.mmdb, the test's threat database, in the shape of the
platform's threat feed:

    198.18.0.0/24   score 70   inside the snippet's band (50-89)
    198.19.0.0/24   score 95   above it: left to a policy rule
    any other       unknown

The networks are the benchmarking range (RFC 2544), not the documentation
ranges: Synapse never bans a documentation, private or CGNAT address, so a
block of one would be refused and the test could not see it.

Scores are unsigned 32-bit integers, which every Synapse release decodes.
The MMDB writer is part of this file, with no dependencies.

    python3 make-threat-mmdb.py     (from this directory)
"""

import ipaddress

NETWORKS = {
    "198.18.0.0/24": {"score": 70, "action": "block", "reason_code": "TEST_MIDDLE"},
    "198.19.0.0/24": {"score": 95, "action": "block", "reason_code": "TEST_HIGH"},
}


def ctrl(type_no, size):
    head, extra = (size, b"") if size < 29 else (29, bytes([size - 29]))
    if type_no <= 7:
        return bytes([(type_no << 5) | head]) + extra
    return bytes([head, type_no - 7]) + extra


def encode(value, uint=6):
    if isinstance(value, int):
        raw = value.to_bytes({5: 2, 6: 4, 9: 8}[uint], "big").lstrip(b"\0")
        return ctrl(uint, len(raw)) + raw
    if isinstance(value, str):
        raw = value.encode()
        return ctrl(2, len(raw)) + raw
    if isinstance(value, list):
        return ctrl(11, len(value)) + b"".join(encode(v) for v in value)
    if isinstance(value, tuple):  # (uint type, value) for metadata integers
        return encode(value[1], value[0])
    return ctrl(7, len(value)) + b"".join(encode(k) + encode(v) for k, v in value.items())


def build():
    data, offsets = b"", []
    for record in NETWORKS.values():
        offsets.append(len(data))
        data += encode(record)
    # IPv6 tree with IPv4 at ::/96; a record is a node index, the node count
    # for "no data", or node count + 16 + an offset into the data section.
    nodes = [[None, None]]
    for network, offset in zip(NETWORKS, offsets):
        net = ipaddress.ip_network(network)
        bits = int.from_bytes(b"\0" * 12 + net.network_address.packed, "big")
        depth, node = 96 + net.prefixlen, 0
        for i in range(depth):
            bit = (bits >> (127 - i)) & 1
            if i == depth - 1:
                nodes[node][bit] = ("data", offset)
            else:
                if nodes[node][bit] is None:
                    nodes.append([None, None])
                    nodes[node][bit] = ("node", len(nodes) - 1)
                node = nodes[node][bit][1]
    count = len(nodes)

    def value(r):
        return count if r is None else (r[1] if r[0] == "node" else count + 16 + r[1])

    tree = b"".join(value(a).to_bytes(3, "big") + value(b).to_bytes(3, "big") for a, b in nodes)
    metadata = {
        "binary_format_major_version": (5, 2),
        "binary_format_minor_version": (5, 0),
        "build_epoch": (9, 1796040000),
        "database_type": "IP-Metadata",
        "description": {"en": "example threat database for the axon-threat-block test"},
        "ip_version": (5, 6),
        "languages": [],
        "node_count": (6, count),
        "record_size": (5, 24),
    }
    return tree + b"\0" * 16 + data + b"\xab\xcd\xefMaxMind.com" + encode(metadata)


if __name__ == "__main__":
    with open("threat.mmdb", "wb") as f:
        f.write(build())
