-- outbound-portscan: one of your hosts opening connections to many ports of
-- one outside host (a vertical scan), as a compromised or misused machine
-- does.
--
-- Counts the distinct destination ports of each (source, destination) pair
-- for WINDOW seconds from the pair's first connection, and tags the flow
-- that reaches PORTS, once per pair every REPEAT seconds.

local PORTS = 25
local WINDOW = 600
local REPEAT = 3600

local s = axon.stash
if not (s.syn and s.outbound) then
  return nil
end
local seen, counts = axon.shared.scan_seen, axon.shared.scan_counts
if not seen or not counts then
  return nil
end

local ctx = axon.ctx
local pair = ctx.src_ip .. ">" .. ctx.dst_ip
-- add() succeeds only for a key that is not there yet: a port not yet seen
-- for this pair in the window.
if not seen:add("vp|" .. pair .. "|" .. ctx.dst_port, true, WINDOW) then
  return nil
end
local n = counts:incr("vp|" .. pair, 1, 0, WINDOW)
if n and n >= PORTS and seen:add("vp!" .. pair, true, REPEAT) then
  axon.log.warn("outbound-portscan " .. pair .. " ports=" .. n)
  return { tag = "outbound-portscan" }
end
return nil
