-- outbound-sweep: one of your hosts opening connections to one port on many
-- outside hosts (a horizontal scan for SSH, RDP, SMB, databases, ...).
--
-- Web, DNS, mail, time, push and VPN ports are left out: browsers and apps
-- reach hundreds of hosts on those. Counts the distinct destinations of each
-- (source, port) for WINDOW seconds and tags the flow that reaches HOSTS,
-- once per (source, port) every REPEAT seconds.

local HOSTS = 40
local WINDOW = 600
local REPEAT = 3600

local COMMON = {
  [53] = true, [80] = true, [123] = true, [443] = true, [853] = true,
  [465] = true, [587] = true, [993] = true, [995] = true, [5223] = true,
  [5228] = true, [3478] = true, [8080] = true, [8443] = true, [51820] = true,
}

local s = axon.stash
if not (s.syn and s.outbound) then
  return nil
end
local ctx = axon.ctx
local port = ctx.dst_port
if COMMON[port] then
  return nil
end
local seen, counts = axon.shared.scan_seen, axon.shared.scan_counts
if not seen or not counts then
  return nil
end

local key = ctx.src_ip .. ":" .. port
if not seen:add("hs|" .. key .. "|" .. ctx.dst_ip, true, WINDOW) then
  return nil
end
local n = counts:incr("hs|" .. key, 1, 0, WINDOW)
if n and n >= HOSTS and seen:add("hs!" .. key, true, REPEAT) then
  axon.log.warn("outbound-sweep " .. key .. " hosts=" .. n)
  return { tag = "outbound-sweep" }
end
return nil
