// Only trusted module code supplies element names and attribute keys.
function build(node, attrs, children) {
  for (const [key, value] of Object.entries(attrs)) {
    if (value == null || value === false) continue;
    if (key === "click") node.addEventListener("click", value);
    else node.setAttribute(key, value === true ? "" : String(value));
  }
  node.append(...children.filter(child => child != null));
  return node;
}
export function el(tag, attrs = {}, ...children) {
  return build(document.createElement(tag), attrs, children);
}
export function svgEl(tag, attrs = {}, ...children) {
  return build(document.createElementNS("http://www.w3.org/2000/svg", tag), attrs, children);
}
export function clearNode(node, ...children) {
  node.replaceChildren(...children.filter(child => child != null));
}
export const chip = (text, tone = "") => el("span", {class: `chip ${tone}`}, text);
export const pretty = value => JSON.stringify(value, null, 2);
export function facts(entries) {
  return el("dl", {class: "kv"}, ...entries.flatMap(([key, value]) => [
    el("dt", {}, key), el("dd", {class: "mono"}, value ?? "—")
  ]));
}

let bearer = "";
let pendingAuth;
function askToken() {
  if (pendingAuth) return pendingAuth;
  const dialog = document.getElementById("auth");
  const field = document.getElementById("token");
  pendingAuth = new Promise((resolve, reject) => {
    dialog.addEventListener("close", () => {
      const value = field.value.trim();
      field.value = "";
      pendingAuth = undefined;
      if (dialog.returnValue !== "connect" || !value) reject(new Error("Gateway authentication required."));
      else { bearer = value; resolve(); }
    }, {once: true});
    dialog.returnValue = "";
    dialog.showModal();
    field.focus();
  });
  return pendingAuth;
}
export async function apiFetch(path, {body, method = "GET", asText = false} = {}) {
  const request = () => fetch(path, {
    method, mode: "same-origin", cache: "no-store",
    headers: {...(body !== undefined && {"Content-Type": "application/json"}), ...(bearer && {Authorization: "Bearer " + bearer})},
    body: body === undefined ? undefined : JSON.stringify(body)
  });
  const original = bearer;
  let response = await request();
  if (response.status === 401) {
    if (bearer === original) await askToken();
    response = await request();
  }
  if (!response.ok) {
    const detail = (await response.json().catch(() => ({}))).detail;
    throw new Error(typeof detail === "string" ? detail : `Request failed (${response.status})`);
  }
  return asText ? response.text() : response.json();
}

export function connectStream(onFrame, onStatus, onOpen) {
  let retry = 1000;
  let stopped = false;
  let socket, timer;
  function connect() {
    const url = new URL("/ws", location.href);
    url.protocol = location.protocol === "https:" ? "wss:" : "ws:";
    if (bearer) url.searchParams.set("token", bearer);
    socket = new WebSocket(url);
    socket.onopen = () => { retry = 1000; onStatus("Live"); onOpen(); };
    socket.onmessage = ({data}) => {
      let frame;
      try { frame = JSON.parse(data); } catch { return; }
      if (frame && typeof frame === "object") onFrame(frame);
    };
    socket.onclose = () => {
      if (stopped) return;
      onStatus("Reconnecting");
      timer = setTimeout(connect, retry);
      retry = Math.min(30000, retry * 2);
    };
  }
  connect();
  return () => { stopped = true; clearTimeout(timer); socket?.close(); };
}

let toastTimer;
export function toast(message) {
  const box = document.getElementById("toast");
  box.textContent = message;
  box.classList.remove("leaving");
  box.hidden = false;
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => {
    box.classList.add("leaving");
    toastTimer = setTimeout(() => { box.hidden = true; }, 140);
  }, 4500);
}
const rawByWorkspace = new Map();
export function rememberRaw(workspace, value) {
  rawByWorkspace.set(workspace, value);
}
export function drawer(value) {
  const workspace = location.hash.slice(1);
  if (value !== undefined) rememberRaw(workspace, value);
  document.getElementById("raw").textContent = pretty(rawByWorkspace.get(workspace)) ?? "No data selected in this workspace.";
  document.getElementById("drawer").showModal();
}
export function download(filename, content, type) {
  const url = URL.createObjectURL(new Blob([content], {type}));
  const link = el("a", {href: url, download: filename});
  link.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}
