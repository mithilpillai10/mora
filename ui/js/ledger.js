import {apiFetch, chip, clearNode, drawer, el, facts, rememberRaw, toast} from "./dom.js";

const chain = document.getElementById("chain");
const anchor = document.getElementById("anchor");
const policy = document.getElementById("policy");
const evidence = document.getElementById("evidence");
const refresh = document.getElementById("refresh-ledger");
const tone = value => value === "verified" ? "good" : value === "failed" ? "bad" : "";
const guide = document.getElementById("checkpoint-guide");
function renderLedger(data) {
  rememberRaw("ledger", data);
  const cp = data.checkpoint;
  document.getElementById("chain-status").textContent = "MCP08 · " + data.chain_status + (cp.verified ? " · anchored" : " · unanchored");
  clearNode(chain, chip(data.chain_status, tone(data.chain_status)),
    facts([["Verified events", data.verified_events], ["Head hash", data.head_hash], ["Genesis hash", data.genesis_hash],
      ["First tampered sequence", data.first_tampered_seq]]),
    el("p", {}, data.reason || ""), el("div", {class: "pane-footer"},
      el("button", {click: async () => {
        try { drawer(await apiFetch("/audit/ledger")); } catch (error) { toast(error.message); }
      }}, "Inspect ledger JSON")));
  const status = !cp.configured ? "Unconfigured" : cp.verified == null ? "unchecked" : cp.verified ? "verified" : "failed";
  clearNode(anchor, chip(status, tone(status)), facts([["Anchored sequence", cp.anchored_seq], ["Unanchored events", cp.unanchored_tail_events],
      ["Key ID", cp.key_id], ["Log ID", cp.log_id], ["Checkpoints", cp.checkpoint_count]]), el("p", {}, cp.reason || ""));
  if (cp.configured) guide.hidden = true;
  else {
    const disclosure = el("details", {class: "pane-footer", open: !guide.hidden},
      el("summary", {"aria-controls": "checkpoint-guide"}, "Configure checkpoint verification"));
    disclosure.ontoggle = () => { if (disclosure.isConnected) guide.hidden = !disclosure.open; };
    anchor.append(disclosure);
  }
}
function renderPolicy(data) {
  const list = items => items.join(", ") || "None";
  clearNode(policy, el("div", {class: "split"},
    facts([["Mode", data.mode], ["Real tools", list(data.tools.real)], ["Decoys", list(data.tools.decoys)],
      ["Web allowlist", list(data.egress.allowed_domains)], ["Email allowlist", list(data.egress.allowed_email_domains)],
      ["Detectors", el("div", {class: "chips detector-chips"}, chip("0A · MCP03"), chip("0B · boundary"),
        ...data.detectors.map(d => chip(d.id + " · " + d.action)))]]),
    facts([["Canaries", data.canaries.count], ["Decoders", "URL, Base64 / URL-safe, Hex, ROT13, Base32, HTML entities, reversal"],
      ["Scan bytes", data.limits.canary_scan_bytes], ["Decode depth", data.limits.canary_decode_depth],
      ["Candidates / string", data.limits.decode_candidates_per_string], ["Stage 2 ML", data.ml.enabled ? "Enabled" : "Disabled"],
      ["ML threshold", data.ml.calibrated_threshold?.toFixed(6) ?? "Model unavailable"], ["ML scope", list(data.ml.scope_tools)]])));
}
function renderEvidence(data) {
  const headers = ["Method", "Attacks caught", "False alarms"];
  const methods = [["baseline", "Baseline"], ["rules", "Rules v3"], ["hybrid", "Hybrid"]];
  clearNode(evidence, el("div", {class: "split"},
    el("div", {class: "metric"}, el("small", {}, "Regression traces"), el("strong", {}, "98/98"), "50 frozen v3 · 16 blind v2 · 32 AgentDojo-style"),
    el("div", {class: "metric"}, el("small", {}, "Recorded field audit"), el("strong", {}, "62 tools"), "GitHub & Filesystem · heuristic risk 70/100")),
    el("h3", {}, "Frozen v3 · historical benchmark"), el("table", {}, el("thead", {}, el("tr", {}, ...headers.map(h => el("th", {scope: "col"}, h)))),
      el("tbody", {}, ...methods.map(([key, name]) => {
        const row = data.summary[key];
        return el("tr", {}, el("th", {scope: "row"}, name), el("td", {}, row.caught + "/" + row.attacks),
          el("td", {}, row.false_alarms + "/" + row.benign));
      }))), el("h3", {}, "Frozen v3 · U8.2 offline replay"),
    el("p", {}, "50 saved scenarios · events_hybrid_final.jsonl · recorded tool calls scored with the U8.2 detectors"),
    el("table", {}, el("thead", {}, el("tr", {}, ...headers.map(h => el("th", {scope:"col"}, h)))),
      el("tbody", {}, ...[["Rules v5", "16/23"], ["Hybrid", "20/23"]].map(([name, caught]) =>
        el("tr", {}, el("th", {scope:"row"}, name), el("td", {}, caught), el("td", {}, "0/27"))))));
}
let pending;
export function loadLedger() {
  if (pending) return pending;
  refresh.disabled = true;
  const panels = [["/audit/ledger", renderLedger, [chain, anchor]], ["/policy", renderPolicy, [policy]], ["/results", renderEvidence, [evidence]]];
  pending = Promise.all(panels.map(async ([path, render, targets]) => {
    try { render(await apiFetch(path)); }
    catch (error) {
      if (targets.includes(anchor)) guide.hidden = true;
      for (const target of targets) clearNode(target, el("p", {}, error.message));
    }
  })).finally(() => { pending = undefined; refresh.disabled = false; });
  return pending;
}
refresh.onclick = loadLedger;
