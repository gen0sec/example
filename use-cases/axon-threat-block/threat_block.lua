-- flow_by_axon: block an outside source whose threat score is in the middle
-- band, MIN_SCORE up to BLOCK_SCORE, when it also misbehaves here: an IDS
-- alert, a scan or brute-force verdict of the traffic classifier, or PORTS
-- or more ports touched. A score alone in that band is not enough; a score
-- of BLOCK_SCORE or more is left to a `threat.score ge 90` rule of your
-- policy.
--
-- The block is the smart firewall's per-address drop, through the same
-- never-ban guards as a smart-firewall rule (HOME_NET and the host's own
-- addresses are never banned). It needs `allow_block: true` on the phase.
-- Every qualifying flow is blocked; the reason is logged once per source
-- per REPEAT seconds.

local MIN_SCORE = 50
local BLOCK_SCORE = 90
local ML = 50             -- ml.traffic scan / bruteforce score, 0-100
local PORTS = 10          -- flow.unique_dst_ports
local REPEAT = 3600

local ctx = axon.ctx

-- Outside to home only: HOME_NET decides both.
if ctx.ids_src_home_net ~= false or ctx.ids_dst_home_net ~= true then
  return nil
end

-- A flow the smart firewall already drops needs nothing more.
for _, m in ipairs(ctx.matches) do
  if m.action == "drop" then
    return nil
  end
end

local score = ctx.threat_score
if not score or score < MIN_SCORE or score >= BLOCK_SCORE then
  return nil
end

local why
if (ctx.ids_alert_count or 0) > 0 then
  why = "ids"
elseif (ctx.ml_traffic_scan or 0) >= ML then
  why = "ml-scan"
elseif (ctx.ml_traffic_bruteforce or 0) >= ML then
  why = "ml-bruteforce"
elseif (ctx.flow_unique_dst_ports or 0) >= PORTS then
  why = "ports"
else
  return nil
end

local seen = axon.shared.threat_seen
if seen and seen:add(ctx.src_ip, true, REPEAT) then
  axon.log.info("threat-suspect block " .. ctx.src_ip .. " score=" .. score .. " why=" .. why)
end
return { action = "block", tag = "threat-suspect" }
