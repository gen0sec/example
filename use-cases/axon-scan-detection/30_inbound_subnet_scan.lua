-- inbound-subnet-scan: several addresses of one outside /24 that together
-- probe many ports of your network. Internet-wide scanners spread a scan
-- over dozens of addresses, each touching a few ports an hour, so no single
-- address reaches a per-source port-count rule. Summed per /24 they stand
-- out, and the tag names the network to block.
--
-- Counts the distinct destination ports and the distinct source addresses
-- of each /24 for WINDOW seconds from its first probe, and tags the flow
-- that reaches both PORTS and SOURCES, once per /24 every REPEAT seconds.
-- IPv4 only.

local PORTS = 15
local SOURCES = 3
local WINDOW = 3600
local REPEAT = 21600

local s = axon.stash
if not (s.syn and s.inbound) then
  return nil
end
local seen, counts = axon.shared.scan_seen, axon.shared.scan_counts
if not seen or not counts then
  return nil
end

local ctx = axon.ctx
local src = ctx.src_ip
local a, b, c = string.match(src, "^(%d+)%.(%d+)%.(%d+)%.%d+$")
if not a then
  return nil
end
local net = a .. "." .. b .. "." .. c .. ".0/24"

local ports = counts:get("snp|" .. net)
if seen:add("snp|" .. net .. "|" .. ctx.dst_port, true, WINDOW) then
  ports = counts:incr("snp|" .. net, 1, 0, WINDOW)
end
local sources = counts:get("sns|" .. net)
if seen:add("sns|" .. net .. "|" .. src, true, WINDOW) then
  sources = counts:incr("sns|" .. net, 1, 0, WINDOW)
end

if ports and sources and ports >= PORTS and sources >= SOURCES
    and seen:add("sn!" .. net, true, REPEAT) then
  axon.log.warn("inbound-subnet-scan " .. net .. " ports=" .. ports .. " sources=" .. sources)
  return { tag = "inbound-subnet-scan" }
end
return nil
