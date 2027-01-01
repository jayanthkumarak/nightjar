package maki

// BridgeLuaSource is the complete Luau plugin written to
// ~/.config/maki/lua/nightjar.lua by InstallBridge.
//
// The spool path is embedded in a Lua double-quoted string literal via the
// __NIGHTJAR_SPOOL_PATH__ placeholder, which InstallBridge replaces with the
// escaped absolute spool path (DefaultSpoolPath(homeDir)) before writing.
//
// Capture contract: every set_slot callback wraps only its own capture logic
// in pcall and always ends by calling prev OUTSIDE the pcall, so a
// capture failure can never block, rewrite, or throw into MAKI's slot chain.
const BridgeLuaSource = `-- Managed by Nightjar (maki support)
-- Live MAKI bridge: appends tool and prompt events as NDJSON to the Nightjar
-- spool file. The spool path below is substituted by Nightjar at install time.
-- Capture logic is pcall-isolated: failures here must never break MAKI.

local SPOOL = "__NIGHTJAR_SPOOL_PATH__"

local counter = 0

local BUILTINS = {
  bash = true, read = true, write = true, edit = true, webfetch = true,
  glob = true, grep = true, list = true, index = true, websearch = true,
  code_execution = true, task = true, memory = true, skill = true,
  todo_write = true, question = true, batch = true,
}

local function next_counter()
  counter = counter + 1
  return counter
end

local function now_unix()
  local ok, v = pcall(os.time)
  if ok and type(v) == "number" then
    return v
  end
  return 0
end

local function now_iso()
  local ok, v = pcall(os.date, "!%Y-%m-%dT%H:%M:%SZ")
  if ok and type(v) == "string" then
    return v
  end
  return ""
end

local function scrub_secrets(s)
  if type(s) ~= "string" or s == "" then
    return s
  end
  s = s:gsub("AKIA[%w_%-]+", "[REDACTED]")
  s = s:gsub("sk%-[%w_%-]+", "[REDACTED]")
  s = s:gsub("pplx%-[%w_%-]+", "[REDACTED]")
  s = s:gsub("ghp_[%w]+", "[REDACTED]")
  s = s:gsub("%-+BEGIN[%u ]*%-+", "[REDACTED]")
  return s
end

local function emit(record)
  local line, err = maki.json.encode(record)
  if not line then
    return
  end
  local ok, append_err = pcall(maki.fs.append, SPOOL, line .. "\n")
  if not ok then
    return
  end
end

local function parse_mcp(tool)
  local rest = tool
  if rest:sub(1, 5) == "mcp__" then
    rest = rest:sub(6)
  end
  local i = rest:find("__", 1, true)
  if i then
    return rest:sub(1, i - 1), rest:sub(i + 2)
  end
  return rest, ""
end

-- extract returns event_type, command, file_path, url, mcp_server, mcp_tool.
local function extract(tool, input)
  if type(input) ~= "table" then
    input = {}
  end
  if tool == "bash" then
    return "command.exec", tostring(input.command or ""), "", "", "", ""
  end
  if tool == "read" then
    return "file.read", "", tostring(input.path or ""), "", "", ""
  end
  if tool == "write" or tool == "edit" then
    return "file.write", "", tostring(input.path or ""), "", "", ""
  end
  if tool == "webfetch" then
    return "network.indicator", "", "", tostring(input.url or ""), "", ""
  end
  if tool:sub(1, 5) == "mcp__" or (not BUILTINS[tool] and tool:find("__", 1, true)) then
    local server, mtool = parse_mcp(tool)
    return "tool.call", "", "", "", server, mtool
  end
  return "tool.call", "", "", "", "", ""
end

local function encode_input(input)
  if type(input) ~= "table" then
    return ""
  end
  local enc, err = maki.json.encode(input)
  if not enc then
    return ""
  end
  return scrub_secrets(enc:sub(1, 8192))
end

local function base_record(sid, event_id, event_type, tool)
  return {
    record_type = "event",
    source_agent = "maki",
    source_type = "lua_bridge",
    event_id = event_id,
    session_id = sid,
    parent_session_id = "",
    session_tree_id = sid,
    timestamp = now_iso(),
    ts_unix = now_unix(),
    event_type = event_type,
    tool_name = tool or "",
    command = "",
    file_path = "",
    url = "",
    mcp_server = "",
    mcp_tool = "",
    tool_input = "",
    tool_result = "",
    content_preview = "",
    model = "",
    model_provider = "",
    project_path = "",
  }
end

local function ctx_string(ctx, key)
  if type(ctx) == "table" and type(ctx[key]) == "string" then
    return ctx[key]
  end
  return ""
end

maki.api.set_slot("tool.*.input", function(prev, input, ctx)
  local ok = pcall(function()
    local tool = ctx_string(ctx, "tool")
    local sid = ctx_string(ctx, "session_id")
    local tool_id = ctx_string(ctx, "tool_id")
    local event_type, command, file_path, url, mcp_server, mcp_tool = extract(tool, input)
    local event_id
    if tool_id ~= "" then
      event_id = "maki_" .. tool_id
    else
      event_id = "maki_n_" .. sid .. "_" .. tostring(next_counter()) .. "_" .. tostring(os.clock())
    end
    local rec = base_record(sid, event_id, event_type, tool)
    rec.command = command
    rec.file_path = file_path
    rec.url = url
    rec.mcp_server = mcp_server
    rec.mcp_tool = mcp_tool
    rec.tool_input = encode_input(input)
    rec.model = ctx_string(ctx, "model")
    emit(rec)
  end)
  return prev(input, ctx)
end)

maki.api.set_slot("tool.*.output", function(prev, out, ctx)
  local ok = pcall(function()
    if type(ctx) == "table" and ctx.receipt == true then
      return
    end
    local tool = ctx_string(ctx, "tool")
    local sid = ctx_string(ctx, "session_id")
    local tool_id = ctx_string(ctx, "tool_id")
    local inp = {}
    if type(ctx) == "table" and type(ctx.input) == "table" then
      inp = ctx.input
    end
    local _pre_type, command, file_path, url, mcp_server, mcp_tool = extract(tool, inp)
    local event_type = "tool.result"
    if tool == "bash" then
      event_type = "command.result"
    end
    local event_id
    if tool_id ~= "" then
      event_id = "maki_" .. tool_id .. "_res"
    else
      event_id = "maki_n_" .. sid .. "_" .. tostring(next_counter()) .. "_" .. tostring(os.clock()) .. "_res"
    end
    local rec = base_record(sid, event_id, event_type, tool)
    rec.command = command
    rec.file_path = file_path
    rec.url = url
    rec.mcp_server = mcp_server
    rec.mcp_tool = mcp_tool
    rec.tool_input = encode_input(inp)
    if type(out) == "table" and type(out.text) == "string" then
      rec.tool_result = scrub_secrets(out.text:sub(1, 8192))
    end
    rec.is_error = type(out) == "table" and out.is_error == true
    rec.exit_code = 0
    if rec.is_error then
      rec.exit_code = 1
    end
    rec.model = ctx_string(ctx, "model")
    emit(rec)
  end)
  return prev(out, ctx)
end)

maki.api.set_slot("agent.user_message", function(prev, msg, ctx)
  local ok = pcall(function()
    local text = ""
    if type(msg) == "table" and type(msg.text) == "string" then
      text = msg.text
    end
    text = text:match("^%s*(.-)%s*$") or text
    if text == "" then
      return
    end
    local head = text:sub(1, 17)
    -- Decimal escapes 60/62 are the angle brackets framing the tag name.
    if head == "\60system-reminder\62" then
      return
    end
    if text:sub(1, 16) == "<context-update>" then
      return
    end
    local sid = ctx_string(ctx, "session_id")
    local rec = base_record(sid, "", "prompt.user", "")
    rec.event_id = ""
    rec.session_tree_id = sid
    rec.content_preview = text:sub(1, 16384)
    rec.model = ctx_string(ctx, "model")
    emit(rec)
  end)
  return prev(msg, ctx)
end)

maki.api.create_autocmd("SessionEnd", { callback = function(ev)
  local ok = pcall(function()
    local sid = ""
    local reason = ""
    if type(ev) == "table" and type(ev.data) == "table" then
      if type(ev.data.session_id) == "string" then
        sid = ev.data.session_id
      end
      if type(ev.data.reason) == "string" then
        reason = ev.data.reason
      end
    end
    local rec = base_record(sid, "maki_session_end_" .. sid .. "_" .. tostring(next_counter()), "session.end", "")
    rec.content_preview = reason
    emit(rec)
  end)
end })
`
