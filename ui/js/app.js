import {apiFetch, clearNode, connectStream, drawer, el, svgEl, toast} from "./dom.js";
import {initStream, moveFrame, setThreshold, receiveFrame, syncFrames} from "./stream.js";
import {launchScenario, loadLab} from "./lab.js";
import {visitManifest} from "./trifecta.js";
import {loadLedger} from "./ledger.js";

const views = Array.from(document.querySelectorAll(".workspace"));
const links = Array.from(document.querySelectorAll("nav a"));
const modes = Array.from(document.querySelectorAll("[data-mode]"));
const palette = document.getElementById("palette");
const search = document.getElementById("command-search");
const commands = document.getElementById("command-list");
let currentMode, scenarios = [], connected = false, changingMode = false;
function route() {
  const id = location.hash.slice(1);
  const view = views.find(item => item.id === id) || views[0];
  if (view.id !== id) history.replaceState(null, "", "#" + view.id);
  views.forEach(item => { item.hidden = item !== view; });
  links.forEach(link => {
    if (link.hash === "#" + view.id) link.setAttribute("aria-current", "page");
    else link.removeAttribute("aria-current");
  });
  if (connected && view.id === "trifecta") visitManifest();
  window.scrollTo(0, 0);
  if (connected && view.id === "ledger") loadLedger();
  if (connected && view.id === "lab") loadLab().catch(error => toast(error.message));
}
function paintModes() {
  document.getElementById("mode-status").textContent = currentMode || "Mode pending";
  modes.forEach(button => {
    button.setAttribute("aria-pressed", String(button.dataset.mode === currentMode));
    button.disabled = !currentMode || changingMode;
  });
}
async function setMode(mode) {
  if (!currentMode || changingMode || currentMode === mode) return;
  changingMode = true;
  paintModes();
  try {
    currentMode = (await apiFetch("/policy/mode", {method: "POST", body: {mode}})).mode;
    if (location.hash === "#ledger") await loadLedger();
    toast("Gateway mode · " + currentMode);
  } catch (error) { toast(error.message); }
  finally { changingMode = false; paintModes(); }
}
function renderCommands() {
  const items = links.map(link => [link.textContent, () => { location.hash = link.hash; }]);
  if (currentMode) {
    const next = currentMode === "enforce" ? "monitor" : "enforce";
    items.push(["Switch to " + next + " mode", () => setMode(next)]);
  }
  for (const scenario of scenarios) items.push(["Attack Lab · " + scenario.id + " · " + scenario.family,
    () => launchScenario(scenario.id)]);
  const query = search.value.trim().toLowerCase();
  const matches = items.filter(([label]) => label.toLowerCase().includes(query));
  clearNode(commands, ...matches.map(([label, action]) => el("button", {click: () => { palette.close(); action(); }}, label)));
  if (!matches.length) commands.append(el("p", {}, "No matching commands."));
}
function openPalette() {
  if (palette.open) { palette.close(); return; }
  if (document.querySelector("dialog[open]")) return;
  search.value = "";
  renderCommands();
  palette.showModal();
  search.focus();
}
palette.addEventListener("keydown", event => {
  const buttons = [...commands.querySelectorAll("button")];
  if (!buttons.length) return;
  if (event.key === "Enter" && document.activeElement === search) { buttons[0].click(); event.preventDefault(); }
  if (["ArrowDown", "ArrowUp"].includes(event.key)) {
    event.preventDefault();
    const index = buttons.indexOf(document.activeElement);
    const next = event.key === "ArrowDown" ? index + 1 : (index < 0 ? buttons.length : index) - 1;
    buttons[(next + buttons.length) % buttons.length].focus();
  }
});
document.addEventListener("keydown", event => {
  if ((event.ctrlKey || event.metaKey) && event.key.toLowerCase() === "k") {
    event.preventDefault();
    openPalette();
    return;
  }
  if (event.target.closest("input, textarea, select, [contenteditable=true]")) return;
  if (!document.querySelector("dialog[open]") && !event.ctrlKey && !event.metaKey && !event.altKey) {
    if (/^[1-4]$/.test(event.key)) location.hash = links[Number(event.key)-1].hash;
    if (location.hash === "#stream" && ["j","k","/"].includes(event.key)) {
      event.preventDefault();
      if (event.key === "/") document.getElementById("frame-filter").focus();
      else moveFrame(event.key === "j" ? 1 : -1);
    }
  }
});
search.oninput = renderCommands;
document.getElementById("commands").onclick = openPalette;
document.getElementById("open-drawer").onclick = () => drawer();
document.querySelectorAll("[data-close]").forEach(button => { button.onclick = () => button.closest("dialog").close(); });
modes.forEach(button => { button.onclick = () => setMode(button.dataset.mode); });
window.addEventListener("hashchange", route);

// Measure the active control so unequal label widths and font loading keep the indicator aligned.
for (const group of document.querySelectorAll("nav, .segments, #lab-tabs")) {
  function align() {
    const active = group.querySelector('[aria-current="page"], [aria-pressed="true"]');
    if (!active || !active.offsetWidth) return;
    group.style.setProperty("--indicator-x", active.offsetLeft + "px");
    group.style.setProperty("--indicator-w", active.offsetWidth + "px");
    group.style.setProperty("--indicator-h", active.offsetHeight + "px");
  }
  new MutationObserver(align).observe(group, {subtree: true, childList: true, attributes: true,
    attributeFilter: ["aria-pressed", "aria-current"]});
  new ResizeObserver(align).observe(group);
  document.fonts.ready.then(align);
}

const arch = d => svgEl("path", {class: "brand-arch", d, stroke: "#F1F5F9", "stroke-width": 10});
document.getElementById("mark").append(svgEl("svg", {viewBox: "490 77 120 105", fill: "none"},
  arch("M500 175 V112 A25 25 0 0 1 550 112 V148"), arch("M550 112 A25 25 0 0 1 600 112 V175"),
  svgEl("circle", {class: "brand-held-dot", cx: 550, cy: 170, r: 8, fill: "#E2E8F0"})));

function setConnection(value) {
  document.getElementById("connection").textContent = value;
  document.getElementById("signal").className = "signal " + (value === "Live" ? "good" : "warn");
}
async function start() {
  try {
    const policy = await apiFetch("/policy");
    setThreshold(policy.ml.calibrated_threshold);
    currentMode = policy.mode;
    paintModes();
    document.getElementById("ml-status").textContent = policy.ml.enabled ? "ML " + (policy.ml.calibrated_threshold?.toFixed(6) ?? "unavailable") : "ML off";
    connected = true;
    apiFetch("/audit/ledger").then(data => {
      document.getElementById("chain-status").textContent = "MCP08 · " + data.chain_status +
        (data.checkpoint.verified ? " · anchored" : " · unanchored");
    }).catch(() => {});
    route();
    connectStream(receiveFrame, setConnection, syncFrames);
    scenarios = await apiFetch("/scenarios");
    if (palette.open) renderCommands();
  } catch (error) { setConnection("Offline"); toast(error.message + " Reload to reconnect."); }
}
initStream();
route();
start();
