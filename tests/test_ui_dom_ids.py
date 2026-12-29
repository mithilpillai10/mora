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


def test_frontend_server_correlation_and_filters():
    node = shutil.which("node")
    if not node:
        pytest.skip("Node is required")
    script = """
import assert from 'node:assert/strict';
import {
  SERVER_FILTER_ALL,
  SERVER_FILTER_GATEWAY,
  SERVER_FILTER_UNATTRIBUTED,
  aggregateServerIdentity,
  aggregateServerLabel,
  aggregateToolLabel,
  matchesServerFilter,
  pairLiveEvents,
  serverFilterKeyForId,
} from './frontend/src/utils/workbench.ts';

const events = [
  // Interleaved same native tool 'search_code' across gh and git with explicit call_ids.
  {
    id: 'tc-gh',
    ts: '2026-12-22T10:00:00.000000+00:00',
    type: 'tool_call',
    session_id: 's1',
    tool: 'search_code',
    args: { q: 'gh-query' },
    aggregate: { call_id: 'c-gh', server_id: 'gh', native_name: 'search_code', virtual_name: 'gh__search_code', generation: 2 },
  },
  {
    id: 'tc-git',
    ts: '2026-12-22T10:00:00.005000+00:00',
    type: 'tool_call',
    session_id: 's1',
    tool: 'search_code',
    args: { q: 'git-query' },
    aggregate: { call_id: 'c-git', server_id: 'git', native_name: 'search_code', virtual_name: 'git__search_code', generation: 2 },
  },
  // Verdict for git arrives FIRST — must NOT pair with gh by arrival order.
  {
    id: 'vd-git',
    ts: '2026-12-22T10:00:00.015000+00:00',
    type: 'verdict',
    session_id: 's1',
    tool: 'search_code',
    verdict: { action: 'block', detector: 'canary', reason: 'git leak' },
    aggregate: { call_id: 'c-git', server_id: 'git', native_name: 'search_code', virtual_name: 'git__search_code', generation: 2 },
  },
  {
    id: 'vd-gh',
    ts: '2026-12-22T10:00:00.020000+00:00',
    type: 'verdict',
    session_id: 's1',
    tool: 'search_code',
    verdict: { action: 'allow', detector: 'none', reason: 'ok' },
    aggregate: { call_id: 'c-gh', server_id: 'gh', native_name: 'search_code', virtual_name: 'gh__search_code', generation: 2 },
  },
  {
    id: 'tr-gh',
    ts: '2026-12-22T10:00:00.025000+00:00',
    type: 'tool_result',
    session_id: 's1',
    tool: 'search_code',
    aggregate: { call_id: 'c-gh', server_id: 'gh', native_name: 'search_code', virtual_name: 'gh__search_code', generation: 2, outcome: 'complete' },
  },
  // Mismatched server_id sharing same call_id must NOT pair with gh.
  {
    id: 'vd-mismatch',
    ts: '2026-12-22T10:00:00.030000+00:00',
    type: 'verdict',
    session_id: 's1',
    tool: 'search_code',
    verdict: { action: 'block', detector: 'policy', reason: 'mismatch' },
    aggregate: { call_id: 'c-gh', server_id: 'other', native_name: 'search_code', virtual_name: 'other__search_code' },
  },
  // Gateway-owned decoy call.
  {
    id: 'vd-gw',
    ts: '2026-12-22T10:00:00.040000+00:00',
    type: 'verdict',
    session_id: 's1',
    tool: 'admin_reset',
    verdict: { action: 'block', detector: 'decoy', reason: 'decoy' },
    aggregate: { call_id: 'c-gw', gateway_owned: true, native_name: 'admin_reset', virtual_name: 'admin_reset', outcome: 'blocked' },
  },
  // Legacy unattributed call + verdict.
  {
    id: 'tc-leg',
    ts: '2026-12-22T10:00:01.000000+00:00',
    type: 'tool_call',
    session_id: 's-leg',
    tool: 'read_file',
    args: { path: 'a.txt' },
  },
  {
    id: 'vd-leg',
    ts: '2026-12-22T10:00:01.012000+00:00',
    type: 'verdict',
    session_id: 's-leg',
    tool: 'read_file',
    verdict: { action: 'allow', detector: 'none', reason: 'ok' },
  },
];

const rows = pairLiveEvents(events);
const byId = new Map(rows.map((r) => [r.id, r]));

// tool_result must NOT produce a row in the stream.
assert.equal(byId.has('tr-gh'), false);

// gh and git paired cleanly with their own args, verdicts, latencies, and outcomes.
const gh = byId.get('tc-gh');
assert.equal(gh.verdict.action, 'allow');
assert.equal(gh.args.q, 'gh-query');
assert.equal(gh.latency, 20);
assert.equal(gh.aggregate.outcome, 'complete');
assert.equal(aggregateServerIdentity(gh), serverFilterKeyForId('gh'));
assert.equal(aggregateToolLabel(gh), 'gh__search_code');

const git = byId.get('tc-git');
assert.equal(git.verdict.action, 'block');
assert.equal(git.args.q, 'git-query');
assert.equal(git.latency, 10);
assert.equal(aggregateServerIdentity(git), serverFilterKeyForId('git'));
assert.equal(aggregateToolLabel(git), 'git__search_code');

// Mismatched server_id remained unmatched.
const mismatch = byId.get('vd-mismatch');
assert.ok(mismatch);
assert.equal(mismatch.args, undefined);
assert.equal(aggregateServerIdentity(mismatch), serverFilterKeyForId('other'));

// Gateway-owned call attributed distinctly.
const gw = byId.get('vd-gw');
assert.equal(aggregateServerIdentity(gw), SERVER_FILTER_GATEWAY);
assert.equal(aggregateServerLabel(gw), 'Gateway (internal)');

// Legacy call paired identically to prior behavior.
const leg = byId.get('tc-leg');
assert.equal(leg.verdict.action, 'allow');
assert.equal(leg.latency, 10 + 2);
assert.equal(aggregateServerIdentity(leg), SERVER_FILTER_UNATTRIBUTED);
assert.equal(aggregateServerLabel(leg), '—');

// Exact server filtering with collision-free tagged keys.
assert.equal(matchesServerFilter(gh, serverFilterKeyForId('gh')), true);
assert.equal(matchesServerFilter(gh, serverFilterKeyForId('git')), false);
assert.equal(matchesServerFilter(gw, SERVER_FILTER_GATEWAY), true);
assert.equal(matchesServerFilter(leg, SERVER_FILTER_UNATTRIBUTED), true);
assert.equal(matchesServerFilter(leg, SERVER_FILTER_ALL), true);
"""
    run = subprocess.run(
        [node, "--input-type=module", "-e", script], cwd=ROOT, capture_output=True, text=True, timeout=20,
    )
    assert run.returncode == 0, run.stderr


def test_manifest_workspace_multi_server_and_graph_contracts():
    manifest_src = (FRONTEND_SRC / "workspaces" / "ManifestWorkspace.tsx").read_text(encoding="utf-8")
    assert '"/audit/manifest"' in manifest_src
    assert '"/audit/manifest/aggregate"' in manifest_src
    assert '"/policy/behavior/validate"' in manifest_src
    assert "createManifestAuditCoordinator" in manifest_src
    assert "createBehaviorPolicyReviewCoordinator" in manifest_src
    assert "BehaviorPolicyPanel" in manifest_src
    assert "coordinator.openExplicitDrawer(onOpenDrawer)" in manifest_src
    assert "is_runtime_policy: false" in manifest_src
    assert "Static exposure:" in manifest_src
    inspector_src = (FRONTEND_SRC / "workspaces" / "InterceptorWorkspace.tsx").read_text(encoding="utf-8")
    assert "Policy attribution (at decision time)" in inspector_src
    assert "policyDriftLabel" in inspector_src
    assert "does not indicate live gateway policy" in inspector_src
    flow_src = (FRONTEND_SRC / "components" / "TrifectaFlowGraph.tsx").read_text(encoding="utf-8")
    assert 'role="group"' in flow_src and 'role="button"' in flow_src
    assert "trifecta-text-alt" in flow_src


def test_frontend_behavior_policy_review_coordinator_and_attribution():
    node = shutil.which("node")
    if not node:
        pytest.skip("Node is required")
    script = """
import assert from 'node:assert/strict';
import { createBehaviorPolicyReviewCoordinator } from './frontend/src/utils/behaviorPolicyReview.ts';
import {
  pairLiveEvents,
  policyDriftLabel,
  policyDriftTone,
  shortDigest,
} from './frontend/src/utils/workbench.ts';

function deferred() {
  let resolve, reject;
  const promise = new Promise((res, rej) => { resolve = res; reject = rej; });
  return { promise, resolve, reject };
}

const sampleCandidate = {
  available: true,
  state: 'candidate',
  activatable: false,
  server_ids: ['default'],
  policy_digest: 'sha256:' + '1'.repeat(64),
  artifact_digest: 'sha256:' + '2'.repeat(64),
  json: {
    artifact_kind: 'mora.behavior_policy',
    schema_version: 1,
    state: 'candidate',
    source: { origin: 'manifest_audit', analyzer_version: '1.7.0', tool_count: 1 },
    servers: [{
      server_id: 'default',
      on_unknown_tool: 'deny',
      on_missing_tool: 'warn',
      on_definition_drift: 'quarantine',
      recipient_arg_keys: [],
      url_arg_keys: [],
      content_arg_keys: [],
      expected_tool_digests: {},
      tools: { fetch_doc: { roles: ['untrusted_ingress'], blocked: false } },
    }],
  },
  toml: 'artifact_kind = "mora.behavior_policy"\\n',
  suppressed_arg_keys_count: {},
  total_suppressed_arg_keys: 0,
  unpinned_counts: { default: 1 },
  total_unpinned_tools: 1,
  warnings: [],
  diagnostics: [],
  truncated: false,
  error: null,
};

const coord = createBehaviorPolicyReviewCoordinator();
coord.loadCandidate(sampleCandidate);

// Validate preview -> confirm -> verify export enabled.
const d1 = 'sha256:' + 'a'.repeat(64);
const art1 = 'sha256:' + 'b'.repeat(64);
const res1 = await coord.runValidate(async () => ({
  structurally_valid: true,
  offline_valid: true,
  valid: true,
  state: 'candidate',
  review_state: 'candidate',
  review_confirmed: false,
  activatable: false,
  runtime_activation_eligible: false,
  policy_id: null,
  policy_digest: d1,
  artifact_digest: art1,
  server_ids: ['default'],
  tool_count: 1,
  unpinned_counts: { default: 1 },
  total_unpinned_tools: 1,
  diagnostics: [],
  truncated: false,
  pending_checks: ['server_scope', 'operational_egress', 'reserved_names', 'catalog_drift'],
  contextual_note: 'offline',
  activation_notice: 'candidate',
  normalized: null,
  reviewed_artifact: null,
}));
assert.equal(res1.ok, true);
assert.equal(coord.currentPreviewDigest(), d1);
assert.equal(coord.canExportConfirmed(), null);

const conf1 = await coord.runConfirmReview(async (payload) => {
  assert.equal(payload.review.acknowledged_policy_digest, d1);
  return {
    structurally_valid: true,
    offline_valid: true,
    valid: true,
    state: 'reviewed',
    review_state: 'reviewed',
    review_confirmed: true,
    activatable: false,
    runtime_activation_eligible: false,
    policy_id: null,
    policy_digest: d1,
    artifact_digest: 'sha256:' + 'c'.repeat(64),
    server_ids: ['default'],
    tool_count: 1,
    unpinned_counts: { default: 1 },
    total_unpinned_tools: 1,
    diagnostics: [],
    truncated: false,
    pending_checks: ['server_scope', 'operational_egress', 'reserved_names', 'catalog_drift'],
    contextual_note: 'offline',
    activation_notice: 'reviewed',
    normalized: null,
    reviewed_artifact: {
      state: 'reviewed',
      policy_id: null,
      policy_digest: d1,
      artifact_digest: 'sha256:' + 'c'.repeat(64),
      artifact_sha256: 'c'.repeat(64),
      acknowledged_policy_digest: d1,
      reviewed_by: 'op-1',
      reviewed_at: '2026-12-28T08:00:00Z',
      notes: 'ok',
      self_reported: true,
      json: sampleCandidate.json,
      toml: 'state = "reviewed"\\n',
    },
  };
});
assert.equal(conf1.ok, false); // Ack checkbox not yet checked!
coord.setReviewerLabel('op-1');
coord.setReviewNotes('ok');
coord.setAckChecked(true);
const confOk = await coord.runConfirmReview(async (payload) => {
  assert.equal(payload.review.acknowledged_policy_digest, d1);
  assert.equal(payload.review.reviewed_by, 'op-1');
  assert.equal(payload.review.notes, 'ok');
  return {
    structurally_valid: true,
    offline_valid: true,
    valid: true,
    state: 'reviewed',
    review_state: 'reviewed',
    review_confirmed: true,
    activatable: false,
    runtime_activation_eligible: false,
    policy_id: null,
    policy_digest: d1,
    artifact_digest: 'sha256:' + 'c'.repeat(64),
    server_ids: ['default'],
    tool_count: 1,
    unpinned_counts: { default: 1 },
    total_unpinned_tools: 1,
    diagnostics: [],
    truncated: false,
    pending_checks: ['server_scope', 'operational_egress', 'reserved_names', 'catalog_drift'],
    contextual_note: 'offline',
    activation_notice: 'reviewed',
    normalized: null,
    reviewed_artifact: {
      state: 'reviewed',
      policy_id: null,
      policy_digest: d1,
      artifact_digest: 'sha256:' + 'c'.repeat(64),
      artifact_sha256: 'c'.repeat(64),
      acknowledged_policy_digest: d1,
      reviewed_by: 'op-1',
      reviewed_at: '2026-12-28T08:00:00Z',
      notes: 'ok',
      self_reported: true,
      json: sampleCandidate.json,
      toml: 'state = "reviewed"\\n',
    },
  };
});
assert.equal(confOk.ok, true);
assert.equal(coord.canExportConfirmed().artifact_sha256, 'c'.repeat(64));

// B3: Changing reviewer label, notes, or unchecking ack invalidates confirmation immediately,
// preserves valid policy_digest preview, and reverting does NOT resurrect stale confirmation.
coord.setReviewerLabel('op-2');
assert.equal(coord.canExportConfirmed(), null);
assert.equal(coord.currentPreviewDigest(), d1);
assert.equal(coord.getState().ackChecked, false);
coord.setReviewerLabel('op-1');
assert.equal(coord.canExportConfirmed(), null);
assert.equal(coord.getState().ackChecked, false);

// Re-confirm, edit notes, verify invalidated; uncheck ack, verify invalidated.
coord.setAckChecked(true);
await coord.runConfirmReview(async () => ({
  structurally_valid: true, offline_valid: true, valid: true, state: 'reviewed', review_state: 'reviewed',
  review_confirmed: true, activatable: false, runtime_activation_eligible: false, policy_id: null,
  policy_digest: d1, artifact_digest: 'sha256:' + 'd'.repeat(64), server_ids: ['default'], tool_count: 1,
  unpinned_counts: { default: 1 }, total_unpinned_tools: 1, diagnostics: [], truncated: false,
  pending_checks: ['server_scope'], contextual_note: 'offline', activation_notice: null, normalized: null,
  reviewed_artifact: {
    state: 'reviewed', policy_id: null, policy_digest: d1, artifact_digest: 'sha256:' + 'd'.repeat(64),
    artifact_sha256: 'd'.repeat(64), acknowledged_policy_digest: d1, reviewed_by: 'op-1',
    reviewed_at: '2026-12-28T08:00:00Z', notes: 'ok', self_reported: true, json: sampleCandidate.json, toml: 'state = "reviewed"\\n',
  },
}));
assert.equal(coord.canExportConfirmed().artifact_sha256, 'd'.repeat(64));
coord.setReviewNotes('changed-note');
assert.equal(coord.canExportConfirmed(), null);
assert.equal(coord.getState().ackChecked, false);
coord.setReviewNotes('');
assert.equal(coord.canExportConfirmed(), null);

// Metadata edit during in-flight confirmation MUST discard late response.
const inflightConf = deferred();
coord.setAckChecked(true);
const pConf = coord.runConfirmReview(() => inflightConf.promise);
coord.setReviewerLabel('op-late-change');
inflightConf.resolve({
  structurally_valid: true, offline_valid: true, valid: true, state: 'reviewed', review_state: 'reviewed',
  review_confirmed: true, activatable: false, runtime_activation_eligible: false, policy_id: null,
  policy_digest: d1, artifact_digest: 'sha256:' + '9'.repeat(64), server_ids: ['default'], tool_count: 1,
  unpinned_counts: { default: 1 }, total_unpinned_tools: 1, diagnostics: [], truncated: false,
  pending_checks: [], contextual_note: 'offline', activation_notice: null, normalized: null,
  reviewed_artifact: {
    state: 'reviewed', policy_id: null, policy_digest: d1, artifact_digest: 'sha256:' + '9'.repeat(64),
    artifact_sha256: '9'.repeat(64), acknowledged_policy_digest: d1, reviewed_by: 'op-1',
    reviewed_at: '2026-12-28T08:00:00Z', notes: null, self_reported: true, json: sampleCandidate.json, toml: 'state = "reviewed"\\n',
  },
});
const inflightOut = await pConf;
assert.equal(inflightOut.stale, true);
assert.equal(coord.canExportConfirmed(), null);

// B1: Structured edit -> Raw TOML before validation converts authoritatively through backend
// (NEVER reverts to stale candidateMeta.toml!) and preserves blocked + advanced fields.
coord.loadCandidate(sampleCandidate);
coord.toggleToolBlocked('default', 'fetch_doc');
coord.toggleToolRole('default', 'fetch_doc', 'outbound_sink');
const sw1 = await coord.switchEditorMode('raw', 'toml', async (payload) => {
  assert.equal(payload.format, 'json');
  const parsed = JSON.parse(payload.content);
  assert.equal(parsed.servers[0].tools.fetch_doc.blocked, true);
  assert.deepEqual(parsed.servers[0].tools.fetch_doc.roles, ['outbound_sink', 'untrusted_ingress']);
  const normDoc = {
    ...parsed,
    policy_id: 'keep-me',
    servers: [{
      ...parsed.servers[0],
      allowed_domains: ['corp.example'],
      tools: {
        fetch_doc: {
          ...parsed.servers[0].tools.fetch_doc,
          tainted_numeric_caps: { arg: 'amount', max: 3 },
        },
      },
    }],
  };
  return {
    structurally_valid: true, offline_valid: true, valid: true, state: 'candidate', review_state: 'candidate',
    review_confirmed: false, activatable: false, runtime_activation_eligible: false, policy_id: 'keep-me',
    policy_digest: 'sha256:' + 'a'.repeat(64), artifact_digest: 'sha256:' + 'b'.repeat(64),
    server_ids: ['default'], tool_count: 1, unpinned_counts: { default: 1 }, total_unpinned_tools: 1,
    diagnostics: [], truncated: false, pending_checks: ['server_scope'], contextual_note: 'offline',
    activation_notice: null,
    normalized: {
      json: normDoc,
      toml: 'artifact_kind = "mora.behavior_policy"\\n[servers.tools.fetch_doc]\\nblocked = true\\nroles = ["outbound_sink", "untrusted_ingress"]\\n',
    },
    reviewed_artifact: null,
  };
});
assert.equal(sw1.ok, true);
assert.equal(coord.getState().editorMode, 'raw');
assert.equal(coord.getState().rawFormat, 'toml');
assert.ok(coord.getState().rawText.includes('blocked = true'));

// Switch Raw TOML -> Raw JSON -> Structured: advanced fields & blocked survive!
await coord.switchEditorMode('raw', 'json', async () => { throw new Error('should reuse valid preview'); });
assert.equal(coord.getState().rawFormat, 'json');
const rawJsonParsed = JSON.parse(coord.getState().rawText);
assert.equal(rawJsonParsed.policy_id, 'keep-me');
assert.deepEqual(rawJsonParsed.servers[0].allowed_domains, ['corp.example']);
assert.equal(rawJsonParsed.servers[0].tools.fetch_doc.blocked, true);
assert.deepEqual(rawJsonParsed.servers[0].tools.fetch_doc.tainted_numeric_caps, { arg: 'amount', max: 3 });

await coord.switchEditorMode('structured', undefined, async () => { throw new Error('should reuse valid preview'); });
assert.equal(coord.getState().editorMode, 'structured');
assert.equal(coord.getState().draftDoc.policy_id, 'keep-me');
assert.deepEqual(coord.getState().draftDoc.servers[0].allowed_domains, ['corp.example']);
assert.equal(coord.getState().draftDoc.servers[0].tools.fetch_doc.blocked, true);
assert.deepEqual(coord.getState().draftDoc.servers[0].tools.fetch_doc.tainted_numeric_caps, { arg: 'amount', max: 3 });

// Invalid raw edit refuses mode switch and preserves invalid buffer verbatim!
await coord.switchEditorMode('raw', 'toml', async () => { throw new Error('reuse'); });
coord.setRawText('broken = = toml');
const badSw = await coord.switchEditorMode('structured', undefined, async (payload) => {
  assert.equal(payload.content, 'broken = = toml');
  return {
    structurally_valid: false, offline_valid: false, valid: false, state: null, review_state: null,
    review_confirmed: false, activatable: false, runtime_activation_eligible: false, policy_id: null,
    policy_digest: null, artifact_digest: null, server_ids: [], tool_count: 0, unpinned_counts: {},
    total_unpinned_tools: 0, diagnostics: [{ code: 'BP009_INVALID_SCHEMA', path: '$', message: 'Invalid TOML' }],
    truncated: false, pending_checks: [], contextual_note: 'offline', activation_notice: null,
    normalized: null, reviewed_artifact: null,
  };
});
assert.equal(badSw.ok, false);
assert.equal(coord.getState().editorMode, 'raw');
assert.equal(coord.getState().rawText, 'broken = = toml');
assert.ok(coord.getState().transitionError.includes('preserved'));

// Delayed conversion response after newer edit MUST be discarded!
const slowConv = deferred();
const pConv = coord.switchEditorMode('raw', 'json', () => slowConv.promise);
coord.setRawText('newer = "edit"');
slowConv.resolve({
  structurally_valid: true, offline_valid: true, valid: true, state: 'candidate', review_state: 'candidate',
  review_confirmed: false, activatable: false, runtime_activation_eligible: false, policy_id: null,
  policy_digest: 'sha256:' + '5'.repeat(64), artifact_digest: 'sha256:' + '6'.repeat(64),
  server_ids: ['default'], tool_count: 1, unpinned_counts: { default: 1 }, total_unpinned_tools: 1,
  diagnostics: [], truncated: false, pending_checks: [], contextual_note: 'offline', activation_notice: null,
  normalized: { json: sampleCandidate.json, toml: 'stale' }, reviewed_artifact: null,
});
const convOut = await pConv;
assert.equal(convOut.stale, true);
assert.equal(coord.getState().rawText, 'newer = "edit"');
assert.equal(coord.getState().rawFormat, 'toml');

// B4: 950-tool & 1,024-tool structured drafts stay compact (<= 256 KiB UTF-8)!
for (const count of [950, 1024]) {
  const bigTools = {};
  const bigDigests = {};
  for (let i = 0; i < count; i++) {
    const tName = 'x'.repeat(45) + 'tool_' + i;
    bigTools[tName] = { roles: [], blocked: false, review_flags: [] };
    bigDigests[tName] = 'sha256:' + 'a'.repeat(64);
  }
  const bigCandidate = {
    ...sampleCandidate,
    json: {
      ...sampleCandidate.json,
      source: { origin: 'manifest_audit', analyzer_version: '1.7.0', tool_count: count },
      servers: [{
        ...sampleCandidate.json.servers[0],
        expected_tool_digests: bigDigests,
        tools: bigTools,
      }],
    },
  };
  coord.loadCandidate(bigCandidate);
  const compactBytes = new TextEncoder().encode(coord.getState().activeContent).byteLength;
  const prettyBytes = new TextEncoder().encode(JSON.stringify(bigCandidate.json, null, 2)).byteLength;
  assert.ok(compactBytes <= 256 * 1024, `compact bytes ${compactBytes} > 262144 for ${count}`);
  assert.ok(prettyBytes > 256 * 1024, `expected pretty bytes ${prettyBytes} > 262144 for ${count}`);
  coord.toggleToolBlocked('default', 'x'.repeat(45) + 'tool_0');
  const editedBytes = new TextEncoder().encode(coord.getState().activeContent).byteLength;
  assert.ok(editedBytes <= 256 * 1024, `edited compact bytes ${editedBytes} > 262144 for ${count}`);
  // Switching to Raw JSON automatically uses compact JSON when pretty would exceed 256 KiB.
  const swJson = await coord.switchEditorMode('raw', 'json', async (payload) => ({
    structurally_valid: true, offline_valid: true, valid: true, state: 'candidate', review_state: 'candidate',
    review_confirmed: false, activatable: false, runtime_activation_eligible: false, policy_id: null,
    policy_digest: 'sha256:' + '7'.repeat(64), artifact_digest: 'sha256:' + '8'.repeat(64),
    server_ids: ['default'], tool_count: count, unpinned_counts: { default: 0 }, total_unpinned_tools: 0,
    diagnostics: [], truncated: false, pending_checks: ['server_scope'], contextual_note: 'offline',
    activation_notice: null,
    normalized: { json: JSON.parse(payload.content), toml: 'state = "candidate"\\n' },
    reviewed_artifact: null,
  }));
  assert.equal(swJson.ok, true);
  assert.ok(new TextEncoder().encode(coord.getState().rawText).byteLength <= 256 * 1024);
}

// Re-load clean candidate for remaining stale validation & reset assertions.
coord.loadCandidate(sampleCandidate);

// Editing role invalidates confirmation and preview immediately!
coord.toggleToolRole('default', 'fetch_doc', 'outbound_sink');
assert.equal(coord.canExportConfirmed(), null);
assert.equal(coord.currentPreviewDigest(), null);

// Stale out-of-order validation response must be discarded.
const slowVal = deferred();
const fastVal = deferred();
const pSlow = coord.runValidate(() => slowVal.promise);
coord.toggleToolBlocked('default', 'fetch_doc');
const pFast = coord.runValidate(() => fastVal.promise);

const dFast = 'sha256:' + 'f'.repeat(64);
fastVal.resolve({
  structurally_valid: true,
  offline_valid: true,
  valid: true,
  state: 'candidate',
  review_state: 'candidate',
  review_confirmed: false,
  activatable: false,
  runtime_activation_eligible: false,
  policy_id: null,
  policy_digest: dFast,
  artifact_digest: 'sha256:' + 'e'.repeat(64),
  server_ids: ['default'],
  tool_count: 1,
  unpinned_counts: { default: 1 },
  total_unpinned_tools: 1,
  diagnostics: [],
  truncated: false,
  pending_checks: ['server_scope'],
  contextual_note: 'offline',
  activation_notice: null,
  normalized: null,
  reviewed_artifact: null,
});
await pFast;
assert.equal(coord.currentPreviewDigest(), dFast);

slowVal.resolve({
  structurally_valid: true,
  offline_valid: true,
  valid: true,
  state: 'candidate',
  review_state: 'candidate',
  review_confirmed: false,
  activatable: false,
  runtime_activation_eligible: false,
  policy_id: null,
  policy_digest: 'sha256:' + '0'.repeat(64),
  artifact_digest: 'sha256:' + '0'.repeat(64),
  server_ids: ['default'],
  tool_count: 1,
  unpinned_counts: { default: 1 },
  total_unpinned_tools: 1,
  diagnostics: [],
  truncated: false,
  pending_checks: [],
  contextual_note: 'offline',
  activation_notice: null,
  normalized: null,
  reviewed_artifact: null,
});
const outSlow = await pSlow;
assert.equal(outSlow.stale, true);
assert.equal(coord.currentPreviewDigest(), dFast);

// Network failure clears preview and never keeps stale confirmation.
await coord.runValidate(async () => { throw new Error('network down'); });
assert.equal(coord.currentPreviewDigest(), null);
assert.equal(coord.canExportConfirmed(), null);
assert.equal(coord.getState().validationError, 'network down');

// Reset on manifest replacement clears everything.
coord.reset();
assert.equal(coord.getState().initialized, false);
assert.equal(coord.canExportConfirmed(), null);

// Empty / whitespace-only raw buffer refuses Structured conversion without restoring prior draft.
coord.loadCandidate(sampleCandidate);
const swRaw = await coord.switchEditorMode('raw', 'json', async () => ({
  structurally_valid: true, offline_valid: true, valid: true, state: 'candidate', review_state: 'candidate',
  review_confirmed: false, activatable: false, runtime_activation_eligible: false, policy_id: null,
  policy_digest: d1, artifact_digest: art1, server_ids: ['default'], tool_count: 1,
  unpinned_counts: { default: 1 }, total_unpinned_tools: 1, diagnostics: [], truncated: false,
  pending_checks: ['server_scope'], contextual_note: 'offline', activation_notice: null,
  normalized: { json: sampleCandidate.json, toml: 'state = "candidate"\\n' }, reviewed_artifact: null,
}));
assert.equal(swRaw.ok, true);
coord.setRawText('   \\t\\n');
const swBlank = await coord.switchEditorMode('structured', undefined, async () => { throw new Error('must not call backend'); });
assert.equal(swBlank.ok, false);
assert.equal(coord.getState().editorMode, 'raw');
assert.equal(coord.getState().rawText, '   \\t\\n');

// Attribution helpers & pairLiveEvents preserve policy attribution + legacy events.
const pol = {
  policy_id: 'stack-v1',
  policy_digest: d1,
  source: 'reviewed_artifact',
  server_id: 'gh',
  tool_roles: ['untrusted_ingress'],
  drift_status: 'quarantine',
};
const paired = pairLiveEvents([
  { id: 'tc1', ts: '2026-12-28T08:00:00Z', type: 'tool_call', session_id: 's1', tool: 'search_code' },
  { id: 'vd1', ts: '2026-12-28T08:00:01Z', type: 'verdict', session_id: 's1', tool: 'search_code', verdict: { action: 'block', detector: 'policy', reason: 'quarantined' }, policy: pol },
  { id: 'tc2', ts: '2026-12-28T08:00:02Z', type: 'tool_call', session_id: 's2', tool: 'read_file' },
  { id: 'vd2', ts: '2026-12-28T08:00:03Z', type: 'verdict', session_id: 's2', tool: 'read_file', verdict: { action: 'allow', detector: 'none', reason: 'ok' } },
]);
assert.deepEqual(paired.find((r) => r.id === 'tc1').policy, pol);
assert.equal(paired.find((r) => r.id === 'tc2').policy, undefined);
assert.equal(policyDriftTone('clean'), 'good');
assert.equal(policyDriftTone('warn'), 'warn');
assert.equal(policyDriftTone('incomplete_catalog'), 'warn');
assert.equal(policyDriftTone('quarantine'), 'bad');
assert.equal(policyDriftTone('fail_catalog'), 'bad');
assert.equal(policyDriftTone('not_checked'), 'info');
assert.equal(policyDriftLabel('not_checked'), 'Not checked');
assert.equal(policyDriftLabel('incomplete_catalog'), 'Incomplete catalog');
assert.equal(policyDriftLabel('clean'), 'Clean');
assert.equal(policyDriftLabel('warn'), 'Missing-tool warning');
assert.equal(policyDriftLabel('quarantine'), 'Quarantined drift');
assert.equal(policyDriftLabel('fail_catalog'), 'Catalog rejected');
assert.ok(shortDigest(d1).endsWith('…'));
"""
    run = subprocess.run(
        [node, "--input-type=module", "-e", script], cwd=ROOT, capture_output=True, text=True, timeout=20,
    )
    assert run.returncode == 0, run.stderr


def test_frontend_f1_server_id_collisions_and_f2_cross_mode_coordinator():
    node = shutil.which("node")
    if not node:
        pytest.skip("Node is required")
    script = """
import assert from 'node:assert/strict';
import {
  GATEWAY_OWNED_DISPLAY_LABEL,
  SERVER_FILTER_ALL,
  SERVER_FILTER_GATEWAY,
  SERVER_FILTER_UNATTRIBUTED,
  aggregateServerChipLabel,
  aggregateServerIdentity,
  aggregateServerLabel,
  matchesServerFilter,
  pairLiveEvents,
  serverFilterKeyForId,
  serverFilterOptionLabel,
} from './frontend/src/utils/workbench.ts';
import { createManifestAuditCoordinator } from './frontend/src/utils/manifestAudit.ts';

// --- F1: Collision-free identities for valid server IDs "all", "gateway", "unattributed" ---
const events = [
  // Interleaved same session_id, call_id, and tool between configured server "gateway" and gateway_owned.
  {
    id: 'tc-srv-gw',
    ts: '2026-12-22T12:00:00.000000+00:00',
    type: 'tool_call',
    session_id: 's-coll',
    tool: 'admin_reset',
    args: { origin: 'configured-gateway-server' },
    aggregate: { call_id: 'shared-1', server_id: 'gateway', native_name: 'admin_reset', virtual_name: 'gateway__admin_reset', generation: 5 },
  },
  {
    id: 'tc-owned-gw',
    ts: '2026-12-22T12:00:00.002000+00:00',
    type: 'tool_call',
    session_id: 's-coll',
    tool: 'admin_reset',
    args: { origin: 'gateway-owned-decoy' },
    aggregate: { call_id: 'shared-1', gateway_owned: true, native_name: 'admin_reset', virtual_name: 'admin_reset' },
  },
  // Reverse verdict arrival order!
  {
    id: 'vd-owned-gw',
    ts: '2026-12-22T12:00:00.010000+00:00',
    type: 'verdict',
    session_id: 's-coll',
    tool: 'admin_reset',
    verdict: { action: 'block', detector: 'decoy', reason: 'owned decoy blocked' },
    aggregate: { call_id: 'shared-1', gateway_owned: true, native_name: 'admin_reset', virtual_name: 'admin_reset' },
  },
  {
    id: 'tr-owned-gw',
    ts: '2026-12-22T12:00:00.012000+00:00',
    type: 'tool_result',
    session_id: 's-coll',
    tool: 'admin_reset',
    aggregate: { call_id: 'shared-1', gateway_owned: true, native_name: 'admin_reset', virtual_name: 'admin_reset', outcome: 'blocked' },
  },
  {
    id: 'vd-srv-gw',
    ts: '2026-12-22T12:00:00.020000+00:00',
    type: 'verdict',
    session_id: 's-coll',
    tool: 'admin_reset',
    verdict: { action: 'allow', detector: 'none', reason: 'configured server allowed' },
    aggregate: { call_id: 'shared-1', server_id: 'gateway', native_name: 'admin_reset', virtual_name: 'gateway__admin_reset', generation: 5 },
  },
  {
    id: 'tr-srv-gw',
    ts: '2026-12-22T12:00:00.022000+00:00',
    type: 'tool_result',
    session_id: 's-coll',
    tool: 'admin_reset',
    aggregate: { call_id: 'shared-1', server_id: 'gateway', native_name: 'admin_reset', virtual_name: 'gateway__admin_reset', generation: 5, outcome: 'complete' },
  },
  // Literal configured server "gateway-owned" alongside gateway_owned=true with same call_id & reverse verdicts
  {
    id: 'tc-srv-gw-owned',
    ts: '2026-12-22T12:00:00.001000+00:00',
    type: 'tool_call',
    session_id: 's-coll',
    tool: 'admin_reset',
    args: { origin: 'configured-gateway-owned-server' },
    aggregate: { call_id: 'shared-1', server_id: 'gateway-owned', native_name: 'admin_reset', virtual_name: 'gateway-owned__admin_reset', generation: 5 },
  },
  {
    id: 'vd-srv-gw-owned',
    ts: '2026-12-22T12:00:00.015000+00:00',
    type: 'verdict',
    session_id: 's-coll',
    tool: 'admin_reset',
    verdict: { action: 'alert', detector: 'ml', reason: 'configured gateway-owned alert' },
    aggregate: { call_id: 'shared-1', server_id: 'gateway-owned', native_name: 'admin_reset', virtual_name: 'gateway-owned__admin_reset', generation: 5 },
  },
  {
    id: 'tr-srv-gw-owned',
    ts: '2026-12-22T12:00:00.018000+00:00',
    type: 'tool_result',
    session_id: 's-coll',
    tool: 'admin_reset',
    aggregate: { call_id: 'shared-1', server_id: 'gateway-owned', native_name: 'admin_reset', virtual_name: 'gateway-owned__admin_reset', generation: 5, outcome: 'upstream_tool_error' },
  },
  // Server literally named "all"
  {
    id: 'tc-srv-all',
    ts: '2026-12-22T12:00:01.000000+00:00',
    type: 'tool_call',
    session_id: 's-coll',
    tool: 'search_code',
    args: { origin: 'configured-all-server' },
    aggregate: { call_id: 'call-all', server_id: 'all', native_name: 'search_code', virtual_name: 'all__search_code', generation: 5 },
  },
  {
    id: 'vd-srv-all',
    ts: '2026-12-22T12:00:01.005000+00:00',
    type: 'verdict',
    session_id: 's-coll',
    tool: 'search_code',
    verdict: { action: 'alert', detector: 'ml', reason: 'all alert' },
    aggregate: { call_id: 'call-all', server_id: 'all', native_name: 'search_code', virtual_name: 'all__search_code', generation: 5, outcome: 'upstream_tool_error' },
  },
  // Server literally named "unattributed" vs legacy unattributed event
  {
    id: 'tc-srv-unattr',
    ts: '2026-12-22T12:00:02.000000+00:00',
    type: 'tool_call',
    session_id: 's-coll',
    tool: 'read_file',
    args: { origin: 'configured-unattributed-server' },
    aggregate: { call_id: 'call-unattr', server_id: 'unattributed', native_name: 'read_file', virtual_name: 'unattributed__read_file', generation: 5 },
  },
  {
    id: 'vd-srv-unattr',
    ts: '2026-12-22T12:00:02.007000+00:00',
    type: 'verdict',
    session_id: 's-coll',
    tool: 'read_file',
    verdict: { action: 'block', detector: 'canary', reason: 'unattr server blocked' },
    aggregate: { call_id: 'call-unattr', server_id: 'unattributed', native_name: 'read_file', virtual_name: 'unattributed__read_file', generation: 5, outcome: 'blocked' },
  },
  {
    id: 'tc-legacy',
    ts: '2026-12-22T12:00:02.001000+00:00',
    type: 'tool_call',
    session_id: 's-coll',
    tool: 'read_file',
    args: { origin: 'legacy-event' },
  },
  {
    id: 'vd-legacy',
    ts: '2026-12-22T12:00:02.011000+00:00',
    type: 'verdict',
    session_id: 's-coll',
    tool: 'read_file',
    verdict: { action: 'allow', detector: 'none', reason: 'legacy allowed' },
  },
  // Unmatched verdict for gateway-owned sharing call_id with normal server "gh"
  {
    id: 'tc-gh',
    ts: '2026-12-22T12:00:03.000000+00:00',
    type: 'tool_call',
    session_id: 's-coll',
    tool: 'search_code',
    args: { origin: 'gh-server' },
    aggregate: { call_id: 'unmatched-x', server_id: 'gh', native_name: 'search_code', virtual_name: 'gh__search_code', generation: 5 },
  },
  {
    id: 'vd-unmatched-gw',
    ts: '2026-12-22T12:00:03.009000+00:00',
    type: 'verdict',
    session_id: 's-coll',
    tool: 'search_code',
    verdict: { action: 'block', detector: 'policy', reason: 'unmatched gw' },
    aggregate: { call_id: 'unmatched-x', gateway_owned: true, native_name: 'search_code', virtual_name: 'search_code' },
  },
];

const paired = pairLiveEvents(events);
const byId = new Map(paired.map((r) => [r.id, r]));

// Exact verdict, args, latency, and outcome ownership (NO swapping!)
const srvGw = byId.get('tc-srv-gw');
assert.equal(srvGw.args.origin, 'configured-gateway-server');
assert.equal(srvGw.verdict.action, 'allow');
assert.equal(srvGw.latency, 20);
assert.equal(srvGw.aggregate.outcome, 'complete');
assert.equal(aggregateServerIdentity(srvGw), serverFilterKeyForId('gateway'));
assert.equal(aggregateServerLabel(srvGw), 'gateway');

const ownedGw = byId.get('tc-owned-gw');
assert.equal(ownedGw.args.origin, 'gateway-owned-decoy');
assert.equal(ownedGw.verdict.action, 'block');
assert.equal(ownedGw.latency, 8);
assert.equal(ownedGw.aggregate.outcome, 'blocked');
assert.equal(aggregateServerIdentity(ownedGw), SERVER_FILTER_GATEWAY);
assert.equal(aggregateServerLabel(ownedGw), GATEWAY_OWNED_DISPLAY_LABEL);
assert.equal(aggregateServerChipLabel(ownedGw), 'Gateway (internal)');

const srvGwOwned = byId.get('tc-srv-gw-owned');
assert.equal(srvGwOwned.args.origin, 'configured-gateway-owned-server');
assert.equal(srvGwOwned.verdict.action, 'alert');
assert.equal(srvGwOwned.latency, 14);
assert.equal(srvGwOwned.aggregate.outcome, 'upstream_tool_error');
assert.equal(aggregateServerIdentity(srvGwOwned), serverFilterKeyForId('gateway-owned'));
assert.equal(aggregateServerLabel(srvGwOwned), 'gateway-owned');
assert.equal(aggregateServerChipLabel(srvGwOwned), 'gateway-owned');
assert.notEqual(aggregateServerLabel(ownedGw), aggregateServerLabel(srvGwOwned));

const srvAll = byId.get('tc-srv-all');
assert.equal(aggregateServerIdentity(srvAll), serverFilterKeyForId('all'));
assert.equal(aggregateServerLabel(srvAll), 'all');

const srvUnattr = byId.get('tc-srv-unattr');
assert.equal(srvUnattr.verdict.action, 'block');
assert.equal(srvUnattr.args.origin, 'configured-unattributed-server');
assert.equal(aggregateServerIdentity(srvUnattr), serverFilterKeyForId('unattributed'));
assert.equal(aggregateServerLabel(srvUnattr), 'unattributed');

const leg = byId.get('tc-legacy');
assert.equal(leg.verdict.action, 'allow');
assert.equal(leg.args.origin, 'legacy-event');
assert.equal(leg.latency, 10);
assert.equal(aggregateServerIdentity(leg), SERVER_FILTER_UNATTRIBUTED);
assert.equal(aggregateServerLabel(leg), '—');

// Unmatched verdict stayed separate from gh call sharing same call_id
assert.equal(byId.get('tc-gh').verdict, undefined);
assert.equal(byId.get('vd-unmatched-gw').args, undefined);

// Exact filter keys and display labels never collide
const keys = [
  SERVER_FILTER_ALL,
  SERVER_FILTER_GATEWAY,
  SERVER_FILTER_UNATTRIBUTED,
  serverFilterKeyForId('all'),
  serverFilterKeyForId('gateway'),
  serverFilterKeyForId('gateway-owned'),
  serverFilterKeyForId('unattributed'),
  serverFilterKeyForId('gh'),
];
assert.equal(new Set(keys).size, keys.length);
assert.equal(paired.filter((f) => matchesServerFilter(f, SERVER_FILTER_ALL)).length, 8);
assert.deepEqual(paired.filter((f) => matchesServerFilter(f, serverFilterKeyForId('all'))).map((f) => f.id), ['tc-srv-all']);
assert.deepEqual(paired.filter((f) => matchesServerFilter(f, serverFilterKeyForId('gateway'))).map((f) => f.id), ['tc-srv-gw']);
assert.deepEqual(paired.filter((f) => matchesServerFilter(f, serverFilterKeyForId('gateway-owned'))).map((f) => f.id), ['tc-srv-gw-owned']);
assert.deepEqual(paired.filter((f) => matchesServerFilter(f, SERVER_FILTER_GATEWAY)).map((f) => f.id).sort(), ['tc-owned-gw', 'vd-unmatched-gw']);
assert.deepEqual(paired.filter((f) => matchesServerFilter(f, serverFilterKeyForId('unattributed'))).map((f) => f.id), ['tc-srv-unattr']);
assert.deepEqual(paired.filter((f) => matchesServerFilter(f, SERVER_FILTER_UNATTRIBUTED)).map((f) => f.id), ['tc-legacy']);
assert.equal(serverFilterOptionLabel(SERVER_FILTER_GATEWAY), 'Gateway (internal)');
assert.equal(serverFilterOptionLabel(serverFilterKeyForId('gateway-owned')), 'gateway-owned');
assert.equal(serverFilterOptionLabel(serverFilterKeyForId('gateway')), 'gateway');
assert.equal(serverFilterOptionLabel(SERVER_FILTER_UNATTRIBUTED), 'unattributed (legacy)');
assert.equal(serverFilterOptionLabel(serverFilterKeyForId('unattributed')), 'unattributed');
assert.equal(serverFilterOptionLabel(SERVER_FILTER_ALL), 'All servers');
assert.equal(serverFilterOptionLabel(serverFilterKeyForId('all')), 'all');

// --- F2: Deterministic delayed-response regressions on production coordinator ---
function deferred() {
  let resolve, reject;
  const promise = new Promise((res, rej) => { resolve = res; reject = rej; });
  return { promise, resolve, reject };
}

let drawerRaw = undefined;
const coord = createManifestAuditCoordinator({
  initialMode: 'single',
  onRememberRaw: (value) => { drawerRaw = value; },
});

// Case 1: single -> multi -> late single success must NOT overwrite multi drawer,
// and switching back to single restores single's valid result.
const dS1 = deferred();
const pS1 = coord.runAudit('single', () => dS1.promise, { loading: 'L', done: 'D' });
assert.equal(drawerRaw, undefined);
coord.switchMode('multi');
const dM1 = deferred();
const pM1 = coord.runAudit('multi', () => dM1.promise, { loading: 'LM', done: 'DM' });
dM1.resolve({ kind: 'multi-report-1' });
await pM1;
assert.deepEqual(drawerRaw, { kind: 'multi-report-1' });

// Delayed S1 resolves while in multi: drawer MUST stay multi-report-1!
dS1.resolve({ kind: 'single-report-1' });
await pS1;
assert.deepEqual(drawerRaw, { kind: 'multi-report-1' });
assert.deepEqual(coord.getState().mode, 'multi');
let explicit = null;
coord.openExplicitDrawer((v) => { explicit = v; });
assert.deepEqual(explicit, { kind: 'multi-report-1' });

// Switching back to single restores S1 cleanly.
coord.switchMode('single');
assert.deepEqual(drawerRaw, { kind: 'single-report-1' });

// Case 2: multi -> single -> late multi success AND late multi failure
const dM2 = deferred();
coord.switchMode('multi');
const pM2 = coord.runAudit('multi', () => dM2.promise, { loading: 'LM2', done: 'DM2' });
coord.switchMode('single');
const dS2 = deferred();
const pS2 = coord.runAudit('single', () => dS2.promise, { loading: 'LS2', done: 'DS2' });
dS2.resolve({ kind: 'single-report-2' });
await pS2;
assert.deepEqual(drawerRaw, { kind: 'single-report-2' });
dM2.resolve({ kind: 'multi-report-2' });
await pM2;
assert.deepEqual(drawerRaw, { kind: 'single-report-2' });
coord.switchMode('multi');
assert.deepEqual(drawerRaw, { kind: 'multi-report-2' });

// Case 3: Stale failure after edit / repeated request in same mode + cross-mode
const dM3 = deferred();
const pM3 = coord.runAudit('multi', () => dM3.promise, { loading: 'LM3', done: 'DM3' });
coord.invalidate('multi');
const dM4 = deferred();
const pM4 = coord.runAudit('multi', () => dM4.promise, { loading: 'LM4', done: 'DM4' });
dM4.resolve({ kind: 'multi-report-4' });
await pM4;
assert.deepEqual(drawerRaw, { kind: 'multi-report-4' });
dM3.reject(new Error('stale multi failure'));
await pM3;
assert.deepEqual(drawerRaw, { kind: 'multi-report-4' });
assert.deepEqual(coord.getState().multi.result, { kind: 'multi-report-4' });
assert.equal(coord.getState().multi.error, null);
assert.equal(coord.getState().multi.loading, false);
assert.equal(coord.getState().multi.status, 'DM4');

// Case 4: Inactive mode error must NOT clear active mode's drawer
const dS3 = deferred();
coord.switchMode('single');
const pS3 = coord.runAudit('single', () => dS3.promise, { loading: 'LS3', done: 'DS3' });
coord.switchMode('multi');
assert.deepEqual(drawerRaw, { kind: 'multi-report-4' });
dS3.reject(new Error('late single failure'));
await pS3;
assert.deepEqual(drawerRaw, { kind: 'multi-report-4' });
assert.equal(coord.getState().single.error, 'late single failure');
coord.switchMode('single');
assert.equal(drawerRaw, undefined);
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
