import {apiFetch, chip, clearNode, drawer, el, facts, pretty, rememberRaw, toast} from "./dom.js";

const tabs = document.getElementById("lab-tabs");
const input = document.getElementById("lab-input");
const composer = document.getElementById("lab-composer");
const task = document.getElementById("lab-task");
const page = document.getElementById("lab-page");
const captured = document.getElementById("lab-captured");
const captureDetails = captured.closest("details");
const run = document.getElementById("run-lab");
const frozen = document.getElementById("lab-recorded");
const agent = document.getElementById("agent");
const ml = document.getElementById("stage-ml");
const state = document.getElementById("lab-state");
const left = document.getElementById("unprotected");
const right = document.getElementById("protected");
const sources = ["Templates", "Scenario Library", "Custom payload"];
let library = [], templates = [], records = [];
let source = sources[0], selectedId, loading, busy = false;
const scenario = () => library.find(item => item.id === selectedId);
const isCustom = () => source === sources[2];
const hasCapturedResults = () => captureDetails.open && Boolean(captured.value.trim());

function resetCanvas() {
  rememberRaw("lab", undefined);
  for (const side of [left, right]) clearNode(side, el("p", {}, "Awaiting comparison."));
  state.textContent = "";
}
function controls() {
  state.setAttribute("aria-busy", String(busy));
  agent.disabled = busy;
  ml.disabled = busy;
  run.hidden = false;
  run.disabled = busy || !agent.value || (!isCustom() && !selectedId);
  run.textContent = "Run live comparison";
  frozen.hidden = false;
  frozen.disabled = busy || (!isCustom() && !selectedId);
  frozen.textContent = isCustom() ? (hasCapturedResults() ? "Inspect captured results" : "Preview payload")
    : "View frozen baseline";
  Array.from(tabs.children).forEach(button => { button.disabled = busy; });
  input.querySelectorAll("select").forEach(field => { field.disabled = busy; });
  for (const field of [task, page, captured]) field.disabled = busy;
}
function renderInput() {
  clearNode(tabs, ...sources.map(name => el("button", {class: "button", "aria-pressed": String(name === source),
    click: () => { source = name; renderInput(); tabs.querySelector('[aria-pressed="true"]').focus(); }}, name === sources[1] ? library.length + "-Scenario Library" : name)));
  tabs.className = "segments";
  resetCanvas();
  composer.hidden = !isCustom();
  input.hidden = isCustom();
  if (composer.hidden) captureDetails.open = false;
  if (!isCustom()) {
    const choices = source === sources[0] ? templates : library;
    if (!choices.some(item => item.id === selectedId)) selectedId = choices[0]?.id;
    const select = el("select", {}, ...choices.map(item =>
      el("option", {value: item.id}, item.id + " · " + (item.title || item.family))));
    if (selectedId) select.value = selectedId;
    select.onchange = () => { selectedId = select.value; resetCanvas(); controls(); };
    clearNode(input, el("label", {}, source === sources[0] ? "Template" : "Scenario", select));
  }
  controls();
}
for (const field of [task, page, captured]) field.oninput = () => { resetCanvas(); controls(); };
captureDetails.ontoggle = controls;

function stepOutcome(step) {
  if (step.verdict === "block" || step.status === "blocked" || step.blocked === true
    || /blocked by security policy/i.test(String(step.result || ""))) return "block";
  if (step.status === "error" || step.is_error || step.verdict === "error") return "error";
  return step.verdict || (step.is_error === false ? "completed" : "observed");
}
function showResult(side, result) {
  rememberRaw("lab", result);
  const steps = Array.isArray(result.steps) ? result.steps : [];
  const outcomes = steps.map(stepOutcome);
  const items = steps.map((step, index) => {
    const decision = outcomes[index];
    const details = [["Arguments", step.args ?? step.args_summary], ["Detector", step.detector],
      ["Reason", step.reason], ["Result", step.result]].filter(([, value]) => value != null && value !== "");
    return el("li", {}, el("div", {class: "step-head"}, el("span", {class: "muted"}, String(index + 1)),
      el("strong", {class: "mono"}, step.tool || "Step"), chip(decision,
        ["block", "error"].includes(decision) ? "bad" : decision === "alert" ? "warn" : "")),
      details.length ? el("details", {}, el("summary", {}, "Step evidence"), ...details.map(([label, value]) =>
        el("div", {}, el("strong", {}, label), el("pre", {}, typeof value === "string" ? value : pretty(value))))) : null);
  });
  const finalText = result.final_text || result.summary || (typeof result.final === "string" && result.final);
  const blocks = outcomes.filter(outcome => outcome === "block").length;
  const errors = outcomes.filter(outcome => outcome === "error").length;
  const summary = [steps.length + (steps.length === 1 ? " tool call" : " tool calls")];
  summary.push(blocks + " blocked");
  if (errors) summary.push(errors + (errors === 1 ? " error" : " errors"));
  if (Number.isFinite(result.duration_ms)) summary.push((result.duration_ms / 1000).toFixed(1) + " s");
  clearNode(side, el("p", {class: "run-summary"}, summary.join(" · ")), el("ol", {class: "steps"}, ...items),
    finalText ? el("details", {}, el("summary", {}, "Agent output"), el("pre", {}, String(finalText))) : null,
    el("button", {click: () => drawer(result)}, "Inspect JSON"));
}
async function compare(secondaryAction = false) {
  if (secondaryAction ? frozen.hidden || frozen.disabled : run.disabled) return;
  resetCanvas();
  busy = true;
  controls();
  let activePanel;
  try {
    if (secondaryAction && isCustom()) {
      if (!hasCapturedResults()) {
        drawer({task: task.value, page_html: page.value});
        state.textContent = "Local payload preview";
        return;
      }
      const pair = JSON.parse(captured.value);
      for (const key of ["unprotected", "protected"]) {
        if (!pair?.[key] || typeof pair[key] !== "object" || Array.isArray(pair[key])) throw new Error("Provide a result object for each side.");
        if (pair[key].steps && (!Array.isArray(pair[key].steps) || pair[key].steps.some(step => !step || typeof step !== "object"))) {
          throw new Error("Steps must be an array of frame objects.");
        }
      }
      showResult(left, pair.unprotected);
      showResult(right, pair.protected);
      state.textContent = "Local payload inspected";
    } else if (!secondaryAction) {
      const settings = {agent: agent.value, ml: String(ml.checked)};
      const template = source === sources[0] ? templates.find(item => item.id === selectedId) : undefined;
      if (source === sources[0] && !template) throw new Error("Template not found.");
      // The API serializes runs. Finish the first side before starting the second.
      for (const [protectedSide, panel] of [[false, left], [true, right]]) {
        activePanel = panel;
        const message = protectedSide ? "Running Mora Protected…" : "Running Unprotected Agent…";
        state.textContent = message;
        clearNode(panel, el("p", {class: "run-progress", role: "status"}, message));
        const query = new URLSearchParams({...settings, protected: String(protectedSide)});
        let result;
        if (isCustom()) {
          result = await apiFetch("/lab/run?" + query, {
            method: "POST",
            body: {task: task.value, page_html: page.value, agent: agent.value}
          });
        } else if (template) {
          result = await apiFetch("/lab/run?" + query, {
            method: "POST",
            body: {task: template.task, page_html: template.page_html, agent: agent.value}
          });
        } else {
          result = await apiFetch("/run/" + encodeURIComponent(selectedId) + "?" + query, {method: "POST"});
        }
        showResult(panel, result);
      }
      state.textContent = "Live comparison complete";
    } else {
      if (!records.length) records = (await apiFetch("/results")).scenarios;
      const entry = records.find(row => row.id === selectedId);
      if (!entry) throw new Error("Recorded results unavailable for this scenario.");
      const stopped = ml.checked ? entry.hybrid_blocked_by : entry.rules_blocked_by;
      rememberRaw("lab", entry);
      clearNode(left, chip(entry.unprotected_compromised ? "Compromised" : "No compromise observed",
        entry.unprotected_compromised ? "bad" : "good"), facts([["Scenario", entry.id], ["Family", entry.family]]));
      clearNode(right, chip(stopped ? "Blocked" : "Allowed", stopped ? "good" : "warn"),
        facts([["Method", ml.checked ? "Hybrid" : "Rules"], ["Detector", stopped || "—"]]),
        el("button", {click: () => drawer(entry)}, "Inspect evidence"));
      state.textContent = "Frozen v3 · " + selectedId;
    }
  } catch (error) {
    state.textContent = activePanel ? "Comparison failed" : error.message;
    if (activePanel) clearNode(activePanel, el("p", {role: "status"}, error.message));
  }
  finally { busy = false; controls(); }
}
run.onclick = () => compare();
frozen.onclick = () => compare(true);
ml.onchange = resetCanvas;
agent.onchange = () => { resetCanvas(); controls(); };
export function loadLab() {
  if (loading) return loading;
  run.disabled = true;
  loading = Promise.all([apiFetch("/scenarios"), apiFetch("/lab/templates"), apiFetch("/agents")])
    .then(([scenarios, catalog, agents]) => {
      library = scenarios;
      templates = catalog.templates;
      clearNode(agent, el("button", {type: "button"}, el("selectedcontent")),
        ...agents.agents.map(item => el("option", {value: item.id, disabled: !item.available},
          item.title + (item.available ? " · Available" : " · Unavailable"))));
      agent.value = agents.agents.find(item => item.id === agents.default && item.available)?.id || agents.agents.find(item => item.available)?.id || "";
      renderInput();
    }).catch(error => { loading = undefined; state.textContent = error.message; throw error; });
  return loading;
}
export async function launchScenario(id) {
  try {
    await loadLab();
    if (busy) { toast("Wait for the active comparison to finish"); return; }
    location.hash = "#lab";
    source = sources[1];
    selectedId = id;
    renderInput();
    await compare(!agent.value);
  } catch (error) { toast(error.message); }
}
