-- Nightjar native Tern 1.0.5 Luau plugin.
-- Connects to Nightjar's loopback API (http://127.0.0.1:7744) over JSON + SSE
-- to render a calm persistent footer status widget without Electron overhead.

local BASE_URL = "http://127.0.0.1:7744"

local state = {
  posture = "calm",
  open_alerts = 0,
  tamper_events = 0,
  agents_active = 0,
  agents_supported = 12,
  daily_spend = 0.0,
}

local function toneForPosture(p)
  if p == "action_needed" then return "danger" end
  if p == "watch" then return "warning" end
  return "muted"
end

local function labelForState()
  if state.tamper_events > 0 then
    return string.format("Nightjar · TAMPER (%d)", state.tamper_events)
  end
  if state.open_alerts > 0 then
    return string.format("Nightjar · %d Alert(s)", state.open_alerts)
  end
  return string.format("Nightjar · Calm (%d/%d)", state.agents_active, state.agents_supported)
end

local function updateFooter()
  if tern and tern.chrome and tern.chrome.widget then
    tern.chrome.widget("nightjar.status", {
      text = labelForState(),
      tone = toneForPosture(state.posture),
      tooltip = string.format(
        "Posture: %s | Open alerts: %d | Spend today: $%.4f | Click to open %s",
        state.posture, state.open_alerts, state.daily_spend, BASE_URL
      ),
      on_click = function()
        if tern.open_url then tern.open_url(BASE_URL) end
      end,
    })
  end
end

local function refreshOverview()
  if not (tern and tern.fetch) then return end
  tern.fetch(BASE_URL .. "/api/overview", function(res)
    if not res or not res.ok or not res.json then return end
    local ov = res.json
    state.posture = ov.posture or "calm"
    state.open_alerts = ov.open_alerts or 0
    state.agents_active = ov.agents_active or 0
    state.agents_supported = ov.agents_supported or 12
    if ov.coverage then
      state.tamper_events = ov.coverage.tamper_events or 0
      if ov.coverage.daily_decider_cost then
        state.daily_spend = ov.coverage.daily_decider_cost.cost_usd or 0.0
      end
    end
    updateFooter()
  end)
end

-- Subscribe to real-time SSE frames so alerts/tamper updates reflect immediately.
local function subscribeSSE()
  if not (tern and tern.fetch) then return end
  tern.fetch(BASE_URL .. "/api/events", {
    stream = true,
    on_event = function(ev)
      if ev and (ev.type == "alert" or ev.type == "tamper" or ev.type == "feedback" or ev.type == "overview") then
        refreshOverview()
      end
    end,
  })
end

refreshOverview()
subscribeSSE()
