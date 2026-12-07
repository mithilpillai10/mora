import {apiFetch, chip, clearNode, drawer, el, rememberRaw, toast} from "./dom.js";

const catalog = document.getElementById("catalog");
const output = document.getElementById("manifest-result");
const status = document.getElementById("audit-state");
const sample = {tools: [
  {name: "fetch_url", description: "Read a remote page"},
  {name: "read_file", description: "Read a local document"},
  {name: "send_email", inputSchema: {type: "object", properties: {
    to: {type: "string", description: "Recipient\u200b address"}
  }}}
]};
let revision = 0;
function invalidate() {
  revision++;
  rememberRaw("trifecta", undefined);
  clearNode(output);
  status.textContent = "";
}
catalog.addEventListener("input", () => { document.getElementById("catalog-source").textContent = "Edited catalog"; invalidate(); });
function show(audit) {
  rememberRaw("trifecta", audit);
  const groups = [["Untrusted Ingress", audit.ingress_tools], ["Sensitive Reads", audit.sensitive_read_tools],
    ["Outbound Sinks", audit.outbound_sink_tools]];
  const findings = audit.mcp03_findings.flatMap(item => item.findings.map(finding => {
    const split = finding.indexOf(": ");
    const path = split < 0 ? "description" : finding.slice(0, split);
    const message = split < 0 ? finding : finding.slice(split + 2);
    return el("tr", {}, el("td", {}, chip("Warning", "warn")), el("td", {class: "mono"}, item.tool),
      el("td", {class: "mono"}, path), el("td", {}, message));
  }));
  const toml = audit.suggested_profile.toml;
  const profile = el("pre", {}, toml);
  const formats = el("div", {class:"segments", "aria-label":"Profile format"});
  for (const format of ["TOML", "JSON"]) formats.append(el("button", {"aria-pressed":String(format === "TOML"), click: event => {
    profile.textContent = format === "TOML" ? toml : JSON.stringify(audit.suggested_profile.json ?? audit.suggested_profile, null, 2);
    for (const button of formats.children) button.setAttribute("aria-pressed", String(button === event.currentTarget));
  }}, format));
  clearNode(output,
    el("section", {class: "card stack"}, el("div", {class: "card-head"}, el("div", {}, el("h2", {}, "Lethal Trifecta"),
      el("p", {}, audit.tool_count + " tools · " + (audit.trifecta_complete ? "All three capabilities present" : "Partial capability coverage"))),
      chip("Heuristic risk " + audit.risk_score + "/100", audit.trifecta_complete ? "warn" : "info")),
      el("div", {class: "columns"}, ...groups.map(([title, tools]) => el("div", {class: "role-group"},
        el("h3", {}, title), tools.length ? el("ul", {}, ...tools.map(name => el("li", {class: "mono"}, name))) : el("p", {}, "None detected"))))),
    el("section", {class: "card stack"}, el("h2", {}, "MCP03 metadata findings"),
      findings.length ? el("table", {class: "findings"}, el("thead", {}, el("tr", {},
        ...["Severity", "Tool", "Field path", "Finding"].map(label => el("th", {scope: "col"}, label)))), el("tbody", {}, ...findings)) : el("p", {}, "No metadata poisoning warnings.")),
    el("section", {class: "card stack"}, el("div", {class: "card-head"}, el("h2", {}, "Suggested ToolPolicyProfile"),
      el("div", {class: "actions"}, el("button", {click: async () => {
        try { await navigator.clipboard.writeText(profile.textContent); toast("Profile copied."); }
        catch { toast("Clipboard unavailable. Select and copy the TOML below."); }
      }}, "Copy profile"), el("button", {click: () => drawer(audit)}, "Raw JSON"))), formats, profile));
}
async function auditCatalog() {
  invalidate();
  const ticket = revision;
  status.textContent = "Inspecting catalog…";
  try {
    const json = JSON.parse(catalog.value);
    const body = json?.jsonrpc === "2.0" && json.result ? json.result : json;
    const report = await apiFetch("/audit/manifest", {method: "POST", body});
    if (revision !== ticket) return;
    show(report);
    status.textContent = "Audit complete";
  } catch (error) { if (ticket === revision) status.textContent = error.message; }
}
document.getElementById("audit").onclick = auditCatalog;
document.getElementById("sample").onclick = () => {
  document.getElementById("catalog-source").textContent = "Sample catalog — paste your own tools/list JSON to audit";
  catalog.value = JSON.stringify(sample, null, 2);
  auditCatalog();
};

let visited = false;
export function visitManifest() {
  if (visited || catalog.value) return;
  visited = true;
  document.getElementById("sample").click();
}
