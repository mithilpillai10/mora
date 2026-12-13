"""Security, CSS, and build contracts for the React + TypeScript + Vite workbench."""

from pathlib import Path
import re
import shutil
import subprocess

import pytest


ROOT = Path(__file__).resolve().parents[1]
FRONTEND_SRC = ROOT / "frontend" / "src"
CSS_PATH = FRONTEND_SRC / "styles" / "workbench.css"
UI_DIST = ROOT / "ui" / "dist"

FRAMES = {
    "route-in", "route-out", "card-settle", "fade-slide-in", "highlight-new-row",
    "shimmer", "live-pulse", "progress-shimmer", "connector-nudge", "aurora-drift",
    "flow-stream", "bento-in", "spectrum-sweep", "packet-flow", "brand-dot-hold",
    "wave-draw", "tick-in", "matrix-rise", "pulse-line",
}

FORBIDDEN_XSS_SINKS = [
    rb"dangerouslySetInnerHTML",
    rb"\.innerHTML\b",
    rb"\.outerHTML\b",
    rb"insertAdjacentHTML",
    rb"document\s*\.\s*write",
    rb"\beval\s*\(",
    rb"\bnew\s+Function\b",
    rb"\bsetAttribute\s*\([^,]+,\s*false\s*\)",
]

URL_PATTERN = re.compile(r"""(?:https?:)?//[a-z0-9.-]+(?::\d+)?[^\s'"><)]*""", re.I)


def test_no_dangerous_dom_apis_in_frontend_src():
    src_files = [p for p in FRONTEND_SRC.rglob("*") if p.is_file()]
    assert src_files, "frontend/src must contain source files"
    for path in src_files:
        data = path.read_bytes()
        for pattern in FORBIDDEN_XSS_SINKS:
            assert not re.search(pattern, data, re.I), (path, pattern)


def test_no_disallowed_external_urls_in_frontend_src():
    allowed = {"http://www.w3.org/2000/svg"}
    for path in FRONTEND_SRC.rglob("*"):
        if not path.is_file():
            continue
        urls = set(URL_PATTERN.findall(path.read_text(encoding="utf-8")))
        assert urls <= allowed, (path, urls - allowed)


def test_hidden_attribute_is_first_rule_and_u7_animations_survive():
    css = CSS_PATH.read_text(encoding="utf-8")
    assert css.startswith("[hidden] { display: none !important; }")
    names = re.findall(r"@keyframes\s+([\w-]+)", css)
    assert len(names) == 19
    assert set(names) == FRAMES


def test_role_audit_cache_keys_limits_and_stale_response_guards():
    source = (FRONTEND_SRC / "workspaces" / "InterceptorWorkspace.tsx").read_text(encoding="utf-8")
    sequence = source.index("const sequence = ++roleAuditSequenceRef.current")
    key = source.index("const cacheKey = JSON.stringify(names)", sequence)
    guard = source.index("if (sequence !== roleAuditSequenceRef.current) return;", key)
    write = source.index("cache.set(cacheKey, audit)", guard)
    assert source.index("if (cache.size > MAX_ROLE_AUDITS)", write) < source.index("cache.delete(oldest.value)", write)
    assert source.index("roleAuditSequenceRef.current++", write) > source.index("return () =>", write)


def test_delegation_graph_limits_accessible_and_rendered_hops():
    source = (FRONTEND_SRC / "components" / "DelegationTreeGraph.tsx").read_text(encoding="utf-8")
    assert "const MAX_HOPS = 12" in source
    assert "chain.slice(0, MAX_HOPS).map((agent) => abbreviate(agent, MAX_LABEL_LENGTH))" in source
    assert 'aria-label={`${hops.map(' in source and "{hops.map((agent, index)" in source
    assert "+{omitted} omitted" in source
    flow = (FRONTEND_SRC / "components" / "TrifectaFlowGraph.tsx").read_text(encoding="utf-8")
    assert 'role="group"' in flow and 'role="button"' in flow


def test_frontend_auth_retries_and_anchor_status():
    node = shutil.which("node")
    if not node or not (ROOT / "frontend" / "node_modules" / "react").is_dir():
        pytest.skip("Node and the Workbench frontend dependencies are required")
    script = """
import assert from 'node:assert/strict';
import { setImmediate } from 'node:timers/promises';
import { ledgerStatus } from './frontend/src/utils/workbench.ts';

const storage = new Map([['mora.bearerToken', 'expired']]);
globalThis.sessionStorage = {
  getItem: key => storage.get(key),
  setItem: (key, value) => storage.set(key, value),
  removeItem: key => storage.delete(key),
};
const { apiFetch, registerAuthPrompter } = await import('./frontend/src/api/client.ts');
const seen = [];
globalThis.fetch = async (path, options) => {
  const header = options.headers.Authorization;
  seen.push(header);
  if (header === 'Bearer fresh' && path !== '/invalid') return Response.json({ ok: true });
  return Response.json({ detail: 'Unauthorized' }, { status: 401 });
};

let prompts = 0;
let submit;
registerAuthPrompter(() => {
  prompts++;
  return new Promise(resolve => { submit = resolve; });
});
const pending = [apiFetch('/first'), apiFetch('/second')];
await setImmediate();
assert.equal(prompts, 1);
assert.deepEqual(seen, ['Bearer expired', 'Bearer expired']);
submit('fresh');
assert.deepEqual(await Promise.all(pending), [{ ok: true }, { ok: true }]);
assert.deepEqual(seen.slice(2), ['Bearer fresh', 'Bearer fresh']);

registerAuthPrompter(() => Promise.resolve('invalid'));
await assert.rejects(apiFetch('/invalid'), /Unauthorized/);
assert.equal(seen.at(-1), 'Bearer invalid');
assert.equal(storage.has('mora.bearerToken'), false);

const badge = (verified, tail) => ledgerStatus({
  chain_status: 'verified',
  checkpoint: { verified, anchored_seq: 7, unanchored_tail_events: tail },
});
assert.equal(badge(true, 2), 'MCP08 · verified · anchored #7 · +2 tail');
assert.equal(badge(true, 0), 'MCP08 · verified · fully anchored');
assert.equal(badge(false, 0), 'MCP08 · verified · unanchored');
assert.equal(badge(true, null), 'MCP08 · verified · unanchored');
"""
    run = subprocess.run(
        [node, "--input-type=module", "-e", script], cwd=ROOT, capture_output=True, text=True, timeout=20,
    )
    assert run.returncode == 0, run.stderr


def test_built_ui_dist_assets_and_zero_cdn_urls():
    index_html = UI_DIST / "index.html"
    font_names = (
        "InterVariable.woff2",
        "InterVariable-Italic.woff2",
        "JetBrainsMono-Regular.woff2",
        "JetBrainsMono-Medium.woff2",
        "JetBrainsMono-SemiBold.woff2",
    )
    js_assets = list((UI_DIST / "assets").glob("*.js"))
    css_assets = list((UI_DIST / "assets").glob("*.css"))

    assert index_html.is_file(), "ui/dist/index.html missing (run npm --prefix frontend run build)"
    assert js_assets, "ui/dist/assets/*.js missing"
    assert css_assets, "ui/dist/assets/*.css missing"
    built_css = "\n".join(path.read_text(encoding="utf-8") for path in css_assets)
    for name in font_names:
        font_file = UI_DIST / "fonts" / name
        assert font_file.is_file(), f"{font_file} missing"
        assert font_file.read_bytes().startswith(b"wOF2"), font_file
        assert f"/fonts/{name}" in built_css, name

    allowed_js_urls = {
        "http://www.w3.org/2000/svg",
        "http://www.w3.org/1998/Math/MathML",
        "http://www.w3.org/1999/xlink",
        "http://www.w3.org/XML/1998/namespace",
        "https://react.dev/errors/",
    }
    allowed_ofl_urls = {
        "https://github.com/JetBrains/JetBrainsMono",
        "https://openfontlicense.org",
    }

    for path in UI_DIST.rglob("*"):
        if not path.is_file() or path.suffix == ".woff2":
            continue
        urls = set(URL_PATTERN.findall(path.read_text(encoding="utf-8")))
        if path.name == "OFL.txt":
            assert urls <= allowed_ofl_urls, (path, urls - allowed_ofl_urls)
        elif path.suffix == ".js" and path.parent.name == "assets":
            assert urls <= allowed_js_urls, (path, urls - allowed_js_urls)
        else:
            assert not urls, (path, urls)
