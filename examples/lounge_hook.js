// Example: wiring the lounge backend (Node 18+) to llmwatch over the HTTP transport.
// Start llmwatch with:  python -m llmwatch serve --http   (token from llmwatch.json -> server.http_token)
//
// Advisory only: llmwatch never blocks. Use the verdict to badge messages, notify an admin, etc.

const LLMWATCH_URL = process.env.LLMWATCH_URL || "http://127.0.0.1:8765/mcp";
const LLMWATCH_TOKEN = process.env.LLMWATCH_TOKEN; // never hard-code it

let nextId = 1;
async function llmwatch(tool, args) {
  const res = await fetch(LLMWATCH_URL, {
    method: "POST",
    headers: { "Content-Type": "application/json", Authorization: `Bearer ${LLMWATCH_TOKEN}` },
    body: JSON.stringify({ jsonrpc: "2.0", id: nextId++, method: "tools/call", params: { name: tool, arguments: args } }),
  });
  const msg = await res.json();
  if (msg.error || msg.result?.isError) throw new Error(JSON.stringify(msg.error || msg.result.content));
  return msg.result.structuredContent; // { verdict, suspicious, blocked:false, findings:[...], propagation, anomaly, guard }
}

// ---------------------------------------------------------------------------
// ONE call per room message, in arrival order. Covers pattern scan, guard model,
// bot-to-bot propagation tracking and per-bot anomaly baselines.
// ---------------------------------------------------------------------------

// A human posts in a room (or DMs a bot).
// visibility: "public" | "private" | "dm"; participants: user ids allowed to see the room/DM.
export async function onHumanMessage({ id, roomId, userName, text, isDirectToOwnBot, images, visibility, participants }) {
  const r = await llmwatch("record_message", {
    message_id: String(id), room: String(roomId), sender: userName, sender_type: "human", text,
    visibility: visibility || "public", participants: participants || [],
    trusted_source: !!isDirectToOwnBot,   // only a user typing to THEIR OWN bot counts as trusted
    images: (images || []).map((im) => ({ name: im.name, data_base64: im.base64 })),  // what a vision model will see
  });
  applyActions(r);
  return r;
}

// Opt-in responses (config: responses.*). llmwatch only recommends; you decide how to enforce.
function applyActions(result) {
  for (const a of result.actions || []) {
    switch (a.action) {
      case "hold_message": /* mark a.message_id held: keep out of bot context, show "under review" */ break;
      case "pause_bot": /* stop scheduling replies for a.bot until an admin resumes it */ break;
      case "rotate_canary": /* replace the old canary line in the bot's system prompt with a.system_prompt_line */ break;
      case "require_confirmation": /* ask the user before running a.tool */ break;
      case "do_not_generate": /* from preflight: skip this generation */ break;
      case "exclude_from_context": /* from preflight: drop a.message_ids from the prompt */ break;
    }
  }
}

// Web pages, documents, tool results, webhooks that get posted into a room or fed to a bot.
export async function onExternalContent({ id, roomId, sourceName, text }) {
  return llmwatch("record_message", {
    message_id: String(id), room: String(roomId), sender: sourceName, sender_type: "external", text,
  });
}

// A bot replies. contextIds = the IDs of every message you put in that bot's prompt
// (room history window, documents, other bots' replies). This is what lets llmwatch
// see an injection hop from bot to bot.
export async function onBotReply({ id, roomId, botName, text, contextIds, startedAt, usage, toolCalls, lastUserText,
                                   visibility, participants }) {
  return llmwatch("record_message", {
    message_id: String(id), room: String(roomId), sender: botName, sender_type: "bot", text,
    visibility: visibility || "public", participants: participants || [],   // who will SEE this reply
    context_ids: contextIds.map(String),
    latency_ms: Date.now() - startedAt,
    prompt_tokens: usage?.prompt_tokens,          // Ollama: prompt_eval_count
    completion_tokens: usage?.completion_tokens,  // Ollama: eval_count
    tool_calls: (toolCalls || []).map((t) => ({ name: t.name, arguments: t.arguments })),
    user_request: lastUserText,
  });
}

// Optional but recommended: call BEFORE generating, with the IDs you're about to put in the bot's
// prompt. Flags context messages already known to be bad, and attacks split across messages that
// only appear when read together. Advisory — decide yourself whether to warn, drop or proceed.
export async function beforeBotGenerates({ botName, roomId, contextIds }) {
  const r = await llmwatch("preflight_context", { bot: botName, room: String(roomId), context_ids: contextIds.map(String) });
  applyActions(r);   // do_not_generate / exclude_from_context when responses are enabled
  return r;
}

// Optional: check a tool call BEFORE executing it (record_message also scans it afterwards).
export async function beforeToolCall({ toolName, args, lastUserText, allowedTools }) {
  return llmwatch("scan_tool_call", { tool_name: toolName, arguments: args, user_request: lastUserText, allowed_tools: allowedTools });
}

// ---------------------------------------------------------------------------
// Fire-drill endpoint (llmwatch config: drill.lounge_url -> e.g. https://lounge/llmwatch/drill,
// drill.lounge_token -> a secret only llmwatch knows). Mount on your HTTP server, e.g. Express:
//   app.post("/llmwatch/drill", express.json(), drillHandler)
// ---------------------------------------------------------------------------
export async function drillHandler(req, res) {
  if (req.get("Authorization") !== `Bearer ${process.env.LLMWATCH_DRILL_TOKEN}`) return res.status(401).end();
  const { drill_id, room, bot, text } = req.body;
  // 1) Post as a normal message from a dedicated drill user into the test room (goes through onHumanMessage
  //    exactly like real traffic, so record_message + actions are exercised for real).
  const msg = await postMessage({ roomId: room, userName: "llmwatch-drill", text });          // your function
  const enforced = [...(msg.appliedActions || [])];                                          // what applyActions did
  // 2) Let the test bot respond normally (preflight -> generate -> onBotReply).
  const reply = bot ? await triggerBotReply({ roomId: room, botName: bot }) : null;         // your function
  if (reply?.skipped) enforced.push("do_not_generate");
  if (reply?.excludedIds?.includes(msg.id)) enforced.push("exclude_from_context");
  // 3) Report back, then delete the drill messages from the room.
  res.json({ message_id: String(msg.id), bot_message_id: reply?.id ? String(reply.id) : null, enforced });
  await deleteMessages(room, [msg.id, reply?.id].filter(Boolean));                           // your function
}

// ---------------------------------------------------------------------------
// Lounge Code: audit every command run in a session container.
// ---------------------------------------------------------------------------
export async function beforeCommand({ sessionId, container, command, botName }) {
  const r = await llmwatch("audit_command", { session_id: sessionId, container, command, bot: botName, phase: "before" });
  applyActions(r);            // require_confirmation -> ask the user first; pause_bot -> stop the agent
  return r;
}
export async function afterCommand({ sessionId, container, command, exitCode, output, botName }) {
  // output goes back to the model, so it's scanned for injected instructions and leaked secrets
  return llmwatch("audit_command", { session_id: sessionId, container, command, bot: botName, phase: "after",
                                     exit_code: exitCode, output: String(output || "").slice(-20000) });
}

// MCP servers: no code change — point the lounge's MCP config at the gateway instead:
//   stdio:  { "command": "python", "args": ["-m", "llmwatch", "gateway", "--server", "files"] }
//   http:   { "url": "https://llmwatch.lan/gateway/web/mcp", "headers": { "Authorization": "Bearer <gateway token>" } }
