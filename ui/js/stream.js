import {apiFetch, chip, clearNode, download, drawer, el, facts, pretty, rememberRaw, toast} from "./dom.js";

const frames = document.getElementById("frames");
const inspection = document.getElementById("inspection");
const liveButton = document.getElementById("live-source");
const recordedButton = document.getElementById("recorded-source");
const recent = new Map();
let recorded = [];
let source = "live";
let selected;
let filter = "all";
let visibleRows = [];
const search = document.getElementById("frame-filter");
search.oninput = renderRows;
let selectionVersion = 0;
let recordingVersion = 0;
let refreshTimer;
let refreshing = false;
let refreshAgain = false;
let renderPending = false;

let threshold;
let selectedVerdict;
const list = el("div", {class: "frame-list", "aria-label": "Gateway calls"});
const headers = el("div", {class: "frame-columns frame-head", "aria-hidden": "true"},
  ...["Time", "Tool", "Stage / detector", "Latency", "Verdict", "Session"].map(label => el("span", {}, label)));
const actionTone = action => ({allow: "good", block: "bad", alert: "warn", verified: "good", failed: "bad"})[action] || "";
const actionOf = frame => frame.verdict?.action || frame.action;
function incidentId(frame) {
  if (frame.source && frame.id?.startsWith("INC-")) return frame.id;
  if (frame.type === "verdict" && ["block", "alert"].includes(actionOf(frame))) {
    const prefix = (frame.verdict_id || frame.id)?.replaceAll("-", "").slice(0, 8);
    if (/^[a-f\d]{8}$/i.test(prefix)) return "INC-" + prefix;
  }
}
function storeFrame(frame) {
  if (!frame.id || !["verdict", "tool_call"].includes(frame.type)) return;
  recent.set(frame.id, frame);
  if (recent.size > 250) {
    const oldest = [...recent.values()].sort(byTime).pop();
    recent.delete(oldest.id);
  }
}
function byTime(a, b) { return String(b.ts).localeCompare(String(a.ts)); }

export function receiveFrame(frame) {
  storeFrame(frame);
  if (!renderPending && source === "live") {
    renderPending = true;
    requestAnimationFrame(() => { renderPending = false; renderRows(); });
  }
  if (!refreshTimer) refreshTimer = setTimeout(() => { refreshTimer = null; refreshMetrics(); }, 900);
}
export async function syncFrames() {
  try {
    (await apiFetch("/events?limit=250")).forEach(storeFrame);
    renderRows();
  } catch (error) { toast(error.message); }
  refreshMetrics();
}
function metrics(data) {
  const lat = data?.latency_ms;
  const ms = value => value == null ? "—" : value + " ms";
  document.getElementById("latency").textContent = "Median " + ms(lat?.median) + "  ·  p95 " + ms(lat?.p95) + "  ·  " + (lat?.n ?? "—") + " paired";
  const counts = Object.entries(data?.by_detector ?? {}).filter(([, count]) => count > 0);
  document.getElementById("detectors").textContent = counts.length
    ? counts.map(([name, n]) => name + " " + n).join("  ·  ") : "No detector hits";

}
export async function refreshMetrics() {
  if (refreshing) { refreshAgain = true; return; }
  refreshing = true;
  try { metrics(await apiFetch("/overview/live")); } catch (error) { toast(error.message); }
  finally {
    refreshing = false;
    if (refreshAgain) { refreshAgain = false; refreshMetrics(); }
  }
}
// Older events have only session, tool and timestamp. Match their per-tool FIFO
// order, the same convention used by the gateway latency endpoint.
function timestampMicros(timestamp) {
  const fractional = String(timestamp).match(/\.(\d+)/)?.[1] || "";
  return Date.parse(timestamp) * 1000 + Number(fractional.padEnd(6, "0").slice(3, 6));
}
function pairedCalls() {
  const pending = new Map(), rows = [];
  for (const event of [...recent.values()].sort((a,b) => -byTime(a,b))) {
    const key = JSON.stringify([event.session_id, event.tool, event.call_id ?? event.call_sequence ?? null]);
    const queue = pending.get(key) || [];
    if (event.type === "tool_call") {
      const call = {...event};
      queue.push(call);
      pending.set(key, queue);
      rows.push(call);
    } else {
      const call = queue.shift();
      if (call) Object.assign(call, {type: "verdict", verdict: event.verdict, verdict_id: event.id,
        latency: (timestampMicros(event.ts) - timestampMicros(call.ts)) / 1000});
      else rows.push(event);
    }
  }
  return rows.reverse();
}
const reasonOf = frame => frame.verdict?.reason || frame.reason || "";
function classifyFrameStage(frame) {
  const detector = String(frame.verdict?.detector || frame.detector || "none").trim().toLowerCase();
  const reason = reasonOf(frame);
  if (detector === "mcp03" || /rug.pull|metadata poisoning|tool quarantined|definition mutated/i.test(reason)) return ["0A", "MCP03"];
  if (["boundary", "tool not advertised"].includes(detector) ||
      /not advertised|unadvertised tool|exceed maximum|outside (?:the )?sandbox|path traversal/i.test(reason)) return ["0B", "boundary"];
  if (/detector error/i.test(reason)) return ["", "detector error"];
  if (["", "none", "policy"].includes(detector) && ["block", "alert"].includes(actionOf(frame))) return ["0B", "boundary"];
  if (detector === "canary" || detector === "decoy") return ["1A", detector];
  if (detector === "egress") return ["1B", detector];
  if (detector === "ml") return ["2", "ML"];
  return ["", detector && detector !== "none" ? detector : "—"];
}
function renderRows() {
  const all = source === "live" ? pairedCalls() : recorded;
  const query = search.value.trim().toLowerCase();
  const rows = all.filter(frame => (filter === "all" || actionOf(frame) === filter) &&
    [frame.tool, frame.session_id, ...classifyFrameStage(frame), actionOf(frame)].join(" ").toLowerCase().includes(query));
  visibleRows = rows;
  const maxLatency = Math.max(1, ...all.map(frame => frame.latency || 0));
  const filters = document.getElementById("kpis");
  if (!filters.childElementCount) {
    for (const key of ["all","allow","alert","block"]) filters.append(el("button", {"data-filter":key,
      click: () => { filter = key; renderRows(); }}));
    filters.append(el("small"));
  }
  for (const button of filters.querySelectorAll("button")) {
    const key = button.dataset.filter;
    const count = key === "all" ? all.length : all.filter(f => actionOf(f) === key).length;
    button.setAttribute("aria-pressed", String(filter === key));
    button.textContent = key[0].toUpperCase() + key.slice(1) + " (" + count + ")";
  }
  filters.lastElementChild.textContent = "Sessions: " + new Set(all.map(f => f.session_id)).size;
  liveButton.setAttribute("aria-pressed", String(source === "live"));
  recordedButton.setAttribute("aria-pressed", String(source === "recorded"));
  if (!rows.length) {
    ++selectionVersion;
    selected = undefined;
    rememberRaw("stream", undefined);
    clearNode(inspection, el("p", {}, "No matching frame selected."));
    if (all.length) { clearNode(frames, el("p", {class:"empty"}, "No matching calls.")); return; }
    const live = source === "live";
    clearNode(frames, el("div", {class: "empty"}, el("h3", {}, live ? "Waiting for gateway calls" : "No recorded incidents available"),
      el("p", {}, live ? "Calls appear here as the gateway processes them." : "Return to live traffic or compare a scenario in the lab."),
      el("div", {class: "actions"}, el("button", {class: "primary", click: live ? loadRecorded : () => liveButton.click()},
        live ? "Load recorded trace" : "Return to live"), el("a", {class: "button", href: "#lab"}, "Open Attack Lab"))));
    return;
  }
  const scroll = list.scrollTop;
  const focused = list.contains(document.activeElement) && document.activeElement.dataset.id;
  const buttons = rows.map(frame => {
    const action = actionOf(frame) || (frame.protected === false ? "unprotected" : "pending");
    const [stage, name] = classifyFrameStage(frame);
    const cell = value => el("span", {title: value}, value);
    return el("button", {class: "frame frame-columns", "data-id": frame.id, "aria-pressed": String(selected === frame.id), click: () => inspect(frame)},
      cell(String(frame.ts || "").slice(11,19)), cell(frame.tool || "Unknown tool"),
      cell(stage ? stage + " · " + name : name), el("span", {class:"waterfall"}, Number.isFinite(frame.latency)
        ? el("i", {style:"width:" + (32 * frame.latency / maxLatency) + "px"}) : null,
        Number.isFinite(frame.latency) ? frame.latency + " ms" : "—"), chip(action, actionTone(action)), cell(frame.session_id || "—"));
  });
  if (list.parentElement !== frames) clearNode(frames, headers, list);
  clearNode(list, ...buttons);
  if (focused) buttons.find(button => button.dataset.id === focused)?.focus({preventScroll: true});
  list.scrollTop = scroll;
  if (!rows.some(row => row.id === selected)) { inspect(rows[0], false); return; }
  const updated = rows.find(frame => frame.id === selected);
  if (updated?.verdict_id && updated.verdict_id !== selectedVerdict) inspect(updated, false);
}
function liveTimeline(frame) {
  return pairedCalls().reverse().filter(row => row.session_id === frame.session_id && row.ts <= frame.ts)
    .map(row => ({tool: row.tool, verdict: actionOf(row), args_summary: row.args ? pretty(row.args) : ""}));
}
async function showRoles(ribbon, timeline) {
  const names = [...new Set(timeline.map(item => item.tool).filter(Boolean))];
  if (!names.length) { ribbon.textContent = "No observed tool calls."; return; }
  try {
    const audit = await apiFetch("/audit/manifest", {method: "POST", body: {tools: names.map(name => ({name}))}});
    const roles = [["Ingress", audit.ingress_tools], ["Sensitive Read", audit.sensitive_read_tools], ["Sink", audit.outbound_sink_tools]];
    clearNode(ribbon);
    for (const [label, observed] of roles) {
      if (ribbon.childElementCount) ribbon.append(" → ");
      ribbon.append(el("span", {class: "chip " + (observed.length ? "info" : ""), title: observed.join(", ")},
        label + " · " + (observed.length ? "seen" : "unseen")));
    }

  } catch (error) { ribbon.textContent = error.message; }
}
function renderInspector(detail, frame) {
  rememberRaw("stream", detail);
  const timeline = detail.timeline || liveTimeline(frame);
  const step = detail.step ?? timeline.length;
  const chain = detail.audit_chain_status || "unchecked";
  const reason = reasonOf(detail) || reasonOf(frame);
  const [stage, detector] = classifyFrameStage(frame);
  const evidence = detail.evidence || {};
  const args = frame.args || evidence.args || {};
  const action = actionOf(frame) || actionOf(detail);
  let title = detail.title || frame.tool, fields = [];
  if (stage === "0B") {
    title = "Boundary policy " + action + " on " + frame.tool;
    fields = [["Boundary rule", reason]];
  } else if (stage === "0A") {
    title = "Tool integrity decision on " + frame.tool;
    fields = [["Pin / metadata check", reason]];
  } else if (detector === "canary") {
    const match = reason.match(/Canary token detected in args:\s*([^\s(]+)(?:\s*\((.*?)-decoded\))?/i);
    fields = [["Canary match", evidence.matched || match?.[1]],
      ["Encoding chain", evidence.encoding || match?.[2] || (match || evidence.matched ? "Plaintext" : null)]];
  } else if (detector === "decoy") {
    fields = [["Decoy tool", frame.tool], ["Trigger", reason]];
  } else if (stage === "1B") {
    fields = [["Outbound sink", frame.tool], ["Recipient / destination", args.to || args.recipient || args.url],
      ["Taint / egress evidence", reason]];
  } else if (stage === "2") {
    if (action === "block" || action === "alert") title = "Behavioral ML " + action + " on " + frame.tool;
    fields = [["ML score", detail.score ?? frame.verdict?.score], ["Current calibrated threshold", threshold?.toFixed(6)],
      ["Detector reason", reason]];
  }
  fields = fields.filter(([,value]) => value != null && value !== "");
  const ribbon = el("div", {class: "ribbon"}, "Classifying observed tools…");
  showRoles(ribbon, timeline.slice(0, step));
  const entry = detail.id || frame.id;
  const actions = el("div", {class: "inspector-tools actions"}, el("button", {click: () => drawer(detail)}, "Raw JSON"),
    el("button", {click: () => download(entry + ".json", pretty(detail), "application/json")}, "Export JSON"),
    el("button", {click: async () => {
      try {
        const report = detail.source && entry.startsWith("INC-") ?
          await apiFetch("/incidents/" + encodeURIComponent(entry) + "/report?format=md", {asText: true}) :
          ["# MCP frame", entry, "## Observed event", pretty(detail)].join("\n\n");
        download(entry + ".md", report, "text/markdown");
      } catch (error) { toast(error.message); }
    }}, "Export MD"));
  clearNode(inspection,
    el("div", {}, el("h3", {}, title), el("small", {}, detail.source === "benchmark" ? "Recorded benchmark" : "Live gateway")),
    el("div", {class: "chips"}, chip("MCP08 · " + chain, actionTone(chain)), stage ? chip("Stage " + stage + " · " + detector) : null),
    actions, facts([["Session", detail.session_id], ["Decision", detail.action || actionOf(frame) || "Awaiting verdict"], ...(!fields.some(([,v]) => v === reason) && reason ? [["Reason", reason]] : [])]),
    fields.length ? facts(fields) : null,
    el("h3", {}, "Session Taint Ribbon"), ribbon, el("small", {}, "Highlighted roles are inferred from tool names seen through this step, including blocked attempts."),
    el("h3", {}, "Timeline"), el("ol", {class: "timeline"}, ...timeline.map(item => el("li", {},
      el("strong", {class: item.is_incident ? "warn" : ""}, item.tool || "Unknown tool"), " · ", item.verdict || "tools/call",
      el("small", {}, item.args_summary || "")))));
}
async function inspect(frame, scroll = true) {
  const version = ++selectionVersion;
  selected = frame.id;
  selectedVerdict = frame.verdict_id;
  renderRows();
  renderInspector(frame, frame);
  if (scroll && matchMedia("(max-width: 600px)").matches) document.getElementById("inspector").scrollIntoView({block: "start"});
  const id = incidentId(frame);
  if (!id) return;
  try {
    const detail = await apiFetch("/incidents/" + encodeURIComponent(id));
    if (version === selectionVersion) renderInspector(detail, frame);
  } catch (error) { if (version === selectionVersion) toast(error.message); }
}
async function loadRecorded() {
  const ticket = ++recordingVersion;
  try {
    const response = await apiFetch("/incidents?source=benchmark&limit=150");
    if (ticket !== recordingVersion) return;
    recorded = response.incidents;
    selected = undefined;
    ++selectionVersion;
    source = "recorded";
    renderRows();

  } catch (error) { toast(error.message); }
}
export function setThreshold(value) { threshold = value; }
export function initStream() {
  liveButton.onclick = () => {
    ++recordingVersion;
    ++selectionVersion;
    source = "live";
    selected = undefined;
    rememberRaw("stream", undefined);
    clearNode(inspection, el("p", {}, "Select a live frame to inspect its session and evidence."));
    renderRows();
  };
  recordedButton.onclick = loadRecorded;
  metrics(null);
  renderRows();
}

export function moveFrame(delta) {
  if (!visibleRows.length) return;
  const index = visibleRows.findIndex(frame => frame.id === selected);
  const target = visibleRows[Math.max(0, Math.min(visibleRows.length - 1, index + delta))];
  inspect(target, false);
  list.querySelector('[aria-pressed="true"]')?.scrollIntoView({block:"nearest",
    behavior:matchMedia("(prefers-reduced-motion: reduce)").matches ? "instant" : "smooth"});
}
