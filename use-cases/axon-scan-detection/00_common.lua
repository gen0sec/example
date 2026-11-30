-- Stage 0 of the pipeline: work out once per flow what every later stage
-- needs, and hand it down in axon.stash, a table that lives for this one
-- flow and is shared by every stage of the pipeline.
--
--   stash.syn       a client's opening SYN (SYN without ACK)
--   stash.inbound   an outside source reaching a HOME_NET address
--   stash.outbound  a HOME_NET source reaching an outside address
--
-- "Outside" and "home" come from ids.address_vars.HOME_NET in config.yaml.
-- A stage returns nil or { tag = "..." }; tags add up across the stages.

local ctx = axon.ctx
local s = axon.stash

local flags = ctx.tcp_flags
s.syn = ctx.proto == 6 and flags ~= nil and (flags & 0x12) == 0x02

local src_home, dst_home = ctx.ids_src_home_net, ctx.ids_dst_home_net
s.inbound = src_home == false and dst_home == true
s.outbound = src_home == true and dst_home == false

return nil
