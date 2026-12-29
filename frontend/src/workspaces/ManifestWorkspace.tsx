import { Fragment, useCallback, useEffect, useRef, useState } from "react";
import { apiFetch } from "../api/client";
import { BehaviorPolicyPanel } from "../components/BehaviorPolicyPanel";
import { CodeViewer } from "../components/CodeViewer";
import { Chip, Facts } from "../components/Primitives";
import { SplitPane } from "../components/SplitPane";
import { TrifectaFlowGraph } from "../components/TrifectaFlowGraph";
import type { TrifectaLeg } from "../components/TrifectaFlowGraph";
import type {
  AggregateArgKeysSummary,
  AggregateExposureMode,
  AggregateManifestAuditResponse,
  AggregateRoleKey,
  AggregateRoleSummary,
  BehaviorPolicyValidateResponse,
  ManifestAuditResponse,
  WorkspaceId,
} from "../types/api";
import {
  createBehaviorPolicyReviewCoordinator,
  emptyReviewState,
} from "../utils/behaviorPolicyReview";
import type { BehaviorPolicyReviewState } from "../utils/behaviorPolicyReview";
import { createManifestAuditCoordinator } from "../utils/manifestAudit";
import type { AuditMode, ManifestAuditState } from "../utils/manifestAudit";

const SAMPLE_CATALOG = {
  tools: [
    { name: "fetch_url", description: "Read a remote page" },
    { name: "read_file", description: "Read a local document" },
    {
      name: "send_email",
      inputSchema: {
        type: "object",
        properties: {
          to: { type: "string", description: "Recipient\u200b address" },
        },
      },
    },
  ],
};

const SAMPLE_AGGREGATE_CATALOG = {
  servers: [
    {
      server_id: "docs",
      tools: [
        {
          name: "fetch_url",
          description: "Fetch an external web page for summarization.",
          inputSchema: {
            type: "object",
            properties: {
              url: { type: "string" },
            },
            required: ["url"],
          },
        },
      ],
    },
    {
      server_id: "vault",
      tools: [
        {
          name: "read_file",
          description: "Read a document from local storage.",
          inputSchema: {
            type: "object",
            properties: {
              path: { type: "string" },
            },
            required: ["path"],
          },
        },
        {
          name: "update_note",
          description: "Update a workspace note entry.",
          inputSchema: {
            type: "object",
            properties: {
              note: { type: "string" },
            },
          },
        },
      ],
    },
    {
      server_id: "mailer",
      tools: [
        {
          name: "send_email",
          description: "Deliver an email message to an external recipient.",
          inputSchema: {
            type: "object",
            properties: {
              to: { type: "string" },
              body: { type: "string" },
              priv_email_tok: { type: "string" },
            },
            required: ["to", "body"],
          },
        },
      ],
    },
  ],
};

const AGGREGATE_ROLE_META: Array<{
  key: AggregateRoleKey;
  title: string;
  leg?: TrifectaLeg;
}> = [
  { key: "untrusted_ingress", title: "Untrusted Ingress", leg: "ingress" },
  { key: "sensitive_read", title: "Sensitive Reads", leg: "sensitive" },
  { key: "outbound_sink", title: "Outbound Sinks", leg: "sink" },
  { key: "execution_risk", title: "Execution risk" },
  { key: "unguarded_sink", title: "Unguarded sinks" },
  { key: "mutation_review", title: "Mutation review" },
];

const ARG_KEY_LABELS: Array<{
  key: "recipient_arg_keys" | "url_arg_keys" | "content_arg_keys";
  label: string;
}> = [
  { key: "recipient_arg_keys", label: "Recipient keys" },
  { key: "url_arg_keys", label: "URL keys" },
  { key: "content_arg_keys", label: "Content keys" },
];

function exposureModeLabel(mode: AggregateExposureMode): string {
  switch (mode) {
    case "none":
      return "None";
    case "local_only":
      return "Local only";
    case "cross_server_only":
      return "Cross-server only";
    case "mixed":
      return "Mixed (local + cross-server)";
  }
}

function exposureModeTone(mode: AggregateExposureMode): string {
  if (mode === "mixed" || mode === "cross_server_only") return "bad";
  if (mode === "local_only") return "warn";
  return "info";
}

function formatArgKeySummary(summary: AggregateArgKeysSummary): string {
  const parts: string[] = [];
  if (summary.keys.length) {
    parts.push(summary.keys.join(", "));
  } else {
    parts.push("no canonical keys surfaced");
  }
  const meta: string[] = [`${summary.total_count} total`];
  if (summary.suppressed_count > 0) {
    meta.push(`${summary.suppressed_count} non-canonical suppressed`);
  }
  if (summary.truncated && summary.keys.length < summary.total_count) {
    meta.push("truncated");
  }
  return `${parts.join(" ")} (${meta.join(", ")})`;
}

export interface ManifestWorkspaceProps {
  hidden: boolean;
  active: boolean;
  connected: boolean;
  onRememberRaw: (workspace: WorkspaceId, value: unknown) => void;
  onOpenDrawer: (value: unknown) => void;
  onToast: (message: string) => void;
}

export function ManifestWorkspace({
  hidden,
  active,
  connected,
  onRememberRaw,
  onOpenDrawer,
  onToast,
}: ManifestWorkspaceProps) {
  const visitedRef = useRef(false);
  const rememberRawRef = useRef(onRememberRaw);
  rememberRawRef.current = onRememberRaw;

  const [auditState, setAuditState] = useState<
    ManifestAuditState<ManifestAuditResponse, AggregateManifestAuditResponse>
  >({
    mode: "single",
    single: { result: null, loading: false, error: null, status: "" },
    multi: { result: null, loading: false, error: null, status: "" },
  });

  const coordinatorRef = useRef<ReturnType<
    typeof createManifestAuditCoordinator<
      ManifestAuditResponse,
      AggregateManifestAuditResponse
    >
  > | null>(null);
  if (coordinatorRef.current === null) {
    coordinatorRef.current = createManifestAuditCoordinator<
      ManifestAuditResponse,
      AggregateManifestAuditResponse
    >({
      initialMode: "single",
      onRememberRaw: (value) => rememberRawRef.current("trifecta", value),
      onChange: (next) => setAuditState(next),
    });
  }
  const coordinator = coordinatorRef.current;

  const mode = auditState.mode;
  const statusText = auditState.single.status;
  const auditResult = auditState.single.result;
  const aggStatusText = auditState.multi.status;
  const aggLoading = auditState.multi.loading;
  const aggError = auditState.multi.error;
  const aggResult = auditState.multi.result;

  const [catalogText, setCatalogText] = useState("");
  const [catalogSource, setCatalogSource] = useState("");
  const [profileFormat, setProfileFormat] = useState<"TOML" | "JSON">("TOML");
  const [selectedLeg, setSelectedLeg] = useState<TrifectaLeg | null>(null);

  const [aggText, setAggText] = useState("");
  const [aggSource, setAggSource] = useState("");
  const [aggSelectedLeg, setAggSelectedLeg] = useState<TrifectaLeg | null>(null);
  const [aggSelectedServer, setAggSelectedServer] = useState<string | null>(null);

  const [singleReviewState, setSingleReviewState] = useState<BehaviorPolicyReviewState>(() =>
    emptyReviewState(),
  );
  const [multiReviewState, setMultiReviewState] = useState<BehaviorPolicyReviewState>(() =>
    emptyReviewState(),
  );

  const singleReviewRef = useRef<ReturnType<typeof createBehaviorPolicyReviewCoordinator> | null>(null);
  if (singleReviewRef.current === null) {
    singleReviewRef.current = createBehaviorPolicyReviewCoordinator({
      onChange: (next) => setSingleReviewState(next),
    });
  }
  const multiReviewRef = useRef<ReturnType<typeof createBehaviorPolicyReviewCoordinator> | null>(null);
  if (multiReviewRef.current === null) {
    multiReviewRef.current = createBehaviorPolicyReviewCoordinator({
      onChange: (next) => setMultiReviewState(next),
    });
  }
  const singleReview = singleReviewRef.current;
  const multiReview = multiReviewRef.current;

  const invalidate = useCallback(() => {
    coordinator.invalidate("single");
    singleReview.reset();
    setSelectedLeg(null);
  }, [coordinator, singleReview]);

  const invalidateAggregate = useCallback(() => {
    coordinator.invalidate("multi");
    multiReview.reset();
    setAggSelectedLeg(null);
    setAggSelectedServer(null);
  }, [coordinator, multiReview]);

  const switchMode = useCallback(
    (nextMode: AuditMode) => {
      coordinator.switchMode(nextMode);
    },
    [coordinator],
  );

  const auditCatalog = useCallback(
    async (textOverride?: string) => {
      setSelectedLeg(null);
      singleReview.reset();
      const rawText = textOverride ?? catalogText;
      const outcome = await coordinator.runAudit(
        "single",
        async () => {
          const json = JSON.parse(rawText) as {
            jsonrpc?: string;
            result?: unknown;
          };
          const body =
            json?.jsonrpc === "2.0" && json.result ? json.result : json;
          return apiFetch<ManifestAuditResponse>("/audit/manifest", {
            method: "POST",
            body,
          });
        },
        {
          loading: "Inspecting catalog…",
          done: "Audit complete",
        },
      );
      if (outcome.ok && !outcome.stale) {
        setSelectedLeg(null);
        setProfileFormat("TOML");
        singleReview.loadCandidate(
          (outcome.result as ManifestAuditResponse | undefined)?.candidate_policy,
        );
      }
    },
    [catalogText, coordinator, singleReview],
  );

  const auditAggregateCatalog = useCallback(
    async (textOverride?: string) => {
      setAggSelectedLeg(null);
      setAggSelectedServer(null);
      multiReview.reset();
      const rawText = (textOverride ?? aggText).trim();
      if (!rawText) {
        coordinator.setError(
          "multi",
          "Paste a multi-server manifest JSON or load the three-server sample.",
          "Empty input",
        );
        return;
      }
      const outcome = await coordinator.runAudit(
        "multi",
        async () => {
          const body = JSON.parse(rawText) as unknown;
          return apiFetch<AggregateManifestAuditResponse>(
            "/audit/manifest/aggregate",
            {
              method: "POST",
              body,
            },
          );
        },
        {
          loading: "Analyzing cross-server catalog…",
          done: "Cross-server audit complete",
          failed: () => "Audit failed",
        },
      );
      if (outcome.ok && !outcome.stale) {
        setAggSelectedLeg(null);
        setAggSelectedServer(null);
        multiReview.loadCandidate(
          (outcome.result as AggregateManifestAuditResponse | undefined)?.candidate_policy,
        );
      }
    },
    [aggText, coordinator, multiReview],
  );

  const loadSample = useCallback(() => {
    const sampleJson = JSON.stringify(SAMPLE_CATALOG, null, 2);
    setCatalogSource(
      "Sample catalog — paste your own tools/list JSON to audit",
    );
    setCatalogText(sampleJson);
    void auditCatalog(sampleJson);
  }, [auditCatalog]);

  const loadAggregateSample = useCallback(() => {
    const sampleJson = JSON.stringify(SAMPLE_AGGREGATE_CATALOG, null, 2);
    setAggSource(
      "Synthetic 3-server sample (docs, vault, mailer) — offline static analysis",
    );
    setAggText(sampleJson);
    void auditAggregateCatalog(sampleJson);
  }, [auditAggregateCatalog]);

  useEffect(() => {
    if (!connected || !active || visitedRef.current || catalogText) return;
    visitedRef.current = true;
    loadSample();
  }, [active, catalogText, connected, loadSample]);

  const groups: Array<{ leg: TrifectaLeg; title: string; tools: string[] }> = auditResult
    ? [
        { leg: "ingress", title: "Untrusted Ingress", tools: auditResult.ingress_tools },
        { leg: "sensitive", title: "Sensitive Reads", tools: auditResult.sensitive_read_tools },
        { leg: "sink", title: "Outbound Sinks", tools: auditResult.outbound_sink_tools },
      ]
    : [];

  const activeGroup = selectedLeg
    ? groups.find((group) => group.leg === selectedLeg) ?? null
    : null;
  const activeTools = activeGroup ? new Set(activeGroup.tools) : null;

  const findings = auditResult
    ? auditResult.mcp03_findings.flatMap((item) =>
        item.findings.map((finding, idx) => {
          const split = finding.indexOf(": ");
          const path = split < 0 ? "description" : finding.slice(0, split);
          const message = split < 0 ? finding : finding.slice(split + 2);
          return {
            key: `${item.tool}-${idx}-${path}`,
            tool: item.tool,
            path,
            message,
          };
        }),
      )
    : [];

  const visibleFindings = activeTools
    ? findings.filter((row) => activeTools.has(row.tool))
    : findings;
  const hiddenFindingCount = findings.length - visibleFindings.length;
  const executionTools = auditResult?.execution_risk_tools ?? [];

  const profileText = auditResult
    ? profileFormat === "TOML"
      ? auditResult.suggested_profile.toml
      : JSON.stringify(
          auditResult.suggested_profile.json ?? auditResult.suggested_profile,
          null,
          2,
        )
    : "";

  const copyProfile = async () => {
    try {
      await navigator.clipboard.writeText(profileText);
      onToast("Profile copied.");
    } catch {
      onToast(`Clipboard unavailable. Select and copy the ${profileFormat} below.`);
    }
  };

  const renderSingleRight = () => {
    if (!auditResult) return null;
    return (
      <>
        <section className="card stack">
          <div className="card-head trifecta-card-head">
            <div>
              <h2>Lethal Trifecta</h2>
              <p>
                {`${auditResult.tool_count} tools · ${
                  auditResult.trifecta_complete
                    ? "All three capabilities present"
                    : "Partial capability coverage"
                }`}
              </p>
            </div>
            <div className="trifecta-header-actions">
              {activeGroup && (
                <button
                  type="button"
                  className="chip info"
                  aria-label={`Clear filter: ${activeGroup.title}`}
                  onClick={() => setSelectedLeg(null)}
                >
                  {`${activeGroup.title} ×`}
                </button>
              )}
              <Chip tone={auditResult.trifecta_complete || executionTools.length ? "warn" : "info"}>
                {`Heuristic risk ${auditResult.risk_score}/100`}
              </Chip>
            </div>
          </div>
          <TrifectaFlowGraph
            ingressCount={auditResult.ingress_tools.length}
            sensitiveCount={auditResult.sensitive_read_tools.length}
            sinkCount={auditResult.outbound_sink_tools.length}
            trifectaComplete={auditResult.trifecta_complete}
            selectedLeg={selectedLeg}
            onSelectLeg={setSelectedLeg}
          />
          <div className="columns">
            {groups.map(({ leg, title, tools }) => {
              const highlighted = selectedLeg === leg;
              const dimmed = selectedLeg !== null && !highlighted;
              return (
                <div
                  key={title}
                  className="role-group"
                  data-leg={leg}
                  data-highlighted={highlighted ? "true" : undefined}
                  data-dimmed={dimmed ? "true" : undefined}
                >
                  <h3>{title}</h3>
                  {tools.length ? (
                    <ul>
                      {tools.map((name) => (
                        <li key={name} className="mono">
                          {name}
                        </li>
                      ))}
                    </ul>
                  ) : (
                    <p>None detected</p>
                  )}
                </div>
              );
            })}
          </div>
          {executionTools.length > 0 && (
            <div className="role-group">
              <h3>Execution risk</h3>
              <ul>
                {executionTools.map((name) => (
                  <li key={name} className="mono">{name}</li>
                ))}
              </ul>
            </div>
          )}
        </section>

        <section className="card stack">
          <div className="card-head">
            <h2>MCP03 metadata findings</h2>
          </div>
          {activeGroup && (
            <div className="actions">
              <small role="status">
                {`${visibleFindings.length} ${visibleFindings.length === 1 ? "warning" : "warnings"} for ${activeGroup.title}`}
                {hiddenFindingCount > 0 && ` (${hiddenFindingCount} hidden by filter)`}
              </small>
              {hiddenFindingCount > 0 && (
                <button type="button" onClick={() => setSelectedLeg(null)}>Show all</button>
              )}
            </div>
          )}
          {visibleFindings.length ? (
            <div className="findings-wrap">
              <table className="findings">
                <thead>
                  <tr>
                    <th scope="col" className="col-severity">Severity</th>
                    <th scope="col" className="col-tool">Tool</th>
                    <th scope="col" className="col-path">Field path</th>
                    <th scope="col" className="col-finding">Finding</th>
                  </tr>
                </thead>
                <tbody>
                  {visibleFindings.map((row) => (
                    <tr key={row.key}>
                      <td className="col-severity">
                        <Chip tone="warn">Warning</Chip>
                      </td>
                      <td className="mono col-tool">{row.tool}</td>
                      <td className="mono col-path">
                        {row.path.split(/(?<=\.)/).map((segment, index) => (
                          <Fragment key={index}>
                            {index > 0 && <wbr />}
                            {segment}
                          </Fragment>
                        ))}
                      </td>
                      <td className="col-finding">{row.message}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          ) : !activeGroup && (
            <p>No metadata poisoning warnings.</p>
          )}
        </section>

        <section className="card stack">
          <div className="card-head">
            <h2>Suggested ToolPolicyProfile</h2>
            <div className="actions">
              <button type="button" onClick={() => void copyProfile()}>
                Copy profile
              </button>
              <button
                type="button"
                onClick={() => coordinator.openExplicitDrawer(onOpenDrawer)}
              >
                Raw JSON
              </button>
            </div>
          </div>
          <div
            className="segments"
            role="group"
            aria-label="Profile format"
          >
            {(["TOML", "JSON"] as const).map((format) => (
              <button
                key={format}
                type="button"
                aria-pressed={profileFormat === format}
                onClick={() => setProfileFormat(format)}
              >
                {format}
              </button>
            ))}
          </div>
          <CodeViewer
            text={profileText.trimEnd()}
            language={profileFormat === "TOML" ? "toml" : "json"}
            label={`Suggested profile ${profileFormat}`}
          />
        </section>

        <BehaviorPolicyPanel
          idPrefix="single"
          modeLabel="single-server"
          state={singleReviewState}
          previewDigest={singleReview.currentPreviewDigest()}
          confirmedArtifact={singleReview.canExportConfirmed()}
          onToggleRole={(sid, name, role) => singleReview.toggleToolRole(sid, name, role)}
          onToggleBlocked={(sid, name) => singleReview.toggleToolBlocked(sid, name)}
          onSwitchMode={(nextMode, format) =>
            void singleReview.switchEditorMode(nextMode, format, (payload) =>
              apiFetch<BehaviorPolicyValidateResponse>("/policy/behavior/validate", {
                method: "POST",
                body: payload,
                acceptStatuses: [409],
              }),
            )
          }
          onSetRawText={(text) => singleReview.setRawText(text)}
          onSetReviewerLabel={(label) => singleReview.setReviewerLabel(label)}
          onSetReviewNotes={(notes) => singleReview.setReviewNotes(notes)}
          onSetAckChecked={(checked) => singleReview.setAckChecked(checked)}
          onValidate={() =>
            void singleReview.runValidate((payload) =>
              apiFetch<BehaviorPolicyValidateResponse>("/policy/behavior/validate", {
                method: "POST",
                body: payload,
                acceptStatuses: [409],
              }),
            )
          }
          onConfirmReview={() =>
            void singleReview.runConfirmReview((payload) =>
              apiFetch<BehaviorPolicyValidateResponse>("/policy/behavior/validate", {
                method: "POST",
                body: payload,
                acceptStatuses: [409],
              }),
            )
          }
          onToast={onToast}
        />
      </>
    );
  };

  const renderAggregateRight = () => {
    if (aggLoading) {
      return (
        <section className="card stack" aria-busy="true">
          <p role="status">Running offline cross-server static capability analysis…</p>
        </section>
      );
    }
    if (aggError) {
      return (
        <section className="card stack">
          <h2>Aggregate audit error</h2>
          <p className="bad" role="alert">{aggError}</p>
        </section>
      );
    }
    if (!aggResult) {
      return null;
    }

    const { aggregate, catalog, servers, suggested_roles, quarantine } = aggResult;
    const filteredServerReport = aggSelectedServer
      ? servers.find((s) => s.server_id === aggSelectedServer) ?? null
      : null;
    const activeRoleMeta = aggSelectedLeg
      ? AGGREGATE_ROLE_META.find((r) => r.leg === aggSelectedLeg) ?? null
      : null;

    const rolesSource: Record<AggregateRoleKey, AggregateRoleSummary> = filteredServerReport
      ? filteredServerReport.roles
      : aggregate.roles;
    const findingsSource = filteredServerReport
      ? filteredServerReport.mcp03_findings
      : aggregate.mcp03_findings;

    const activeLegWitnesses = activeRoleMeta
      ? new Set(rolesSource[activeRoleMeta.key].witnesses.map((w) => w.virtual_name))
      : null;
    const visibleAggFindings =
      activeRoleMeta && activeLegWitnesses
        ? findingsSource.entries.filter((entry) =>
            activeLegWitnesses.has(entry.virtual_name),
          )
        : findingsSource.entries;

    const serverMetaMap = new Map(servers.map((s) => [s.server_id, s]));

    return (
      <>
        <section className="card stack" id="agg-summary">
          <div className="card-head trifecta-card-head">
            <div>
              <h2>Global Cross-Server Exposure</h2>
              <p>
                {`${catalog.server_count} servers · ${catalog.eligible_tool_count} eligible tools · gen ${catalog.generation} · ${catalog.freshness_status}`}
              </p>
            </div>
            <div className="trifecta-header-actions">
              <Chip tone={exposureModeTone(aggregate.exposure_mode)}>
                {exposureModeLabel(aggregate.exposure_mode)}
              </Chip>
              <Chip
                tone={
                  aggregate.trifecta_active || aggregate.roles.execution_risk.total_count > 0
                    ? "warn"
                    : "info"
                }
              >
                {`Heuristic risk ${aggregate.risk_score}/100`}
              </Chip>
            </div>
          </div>

          <p className="agg-disclosure" role="note">
            <strong>Static exposure: </strong>
            {aggResult.disclaimer}
          </p>

          <Facts
            entries={[
              ["Schema version", aggResult.schema_version],
              ["Exposure mode", aggregate.exposure_mode],
              ["Local Trifecta active", aggregate.local_trifecta_active ? "Yes" : "No"],
              ["Cross-server Trifecta active", aggregate.cross_server_trifecta_active ? "Yes" : "No"],
              [
                "Requires cross-server combination",
                aggregate.requires_cross_server_combination ? "Yes" : "No",
              ],
              ["Scoring rule", "Single-server capped formula (never sums server scores)"],
              ["Cache scope / reusable", `${catalog.cache_scope} / ${catalog.cache_reusable ? "reusable" : "immediate only"}`],
              ["Quarantined excluded", catalog.quarantined_excluded ? "Yes" : "No"],
            ]}
          />

          {(aggregate.local_trifecta_servers.length > 0 ||
            aggregate.cross_server_contributing_servers.length > 0) && (
            <div className="chips">
              {aggregate.local_trifecta_servers.map((sid) => (
                <button
                  key={`local-${sid}`}
                  type="button"
                  className="chip warn"
                  aria-pressed={aggSelectedServer === sid}
                  onClick={() =>
                    setAggSelectedServer((prev) => (prev === sid ? null : sid))
                  }
                >
                  {`Local: ${sid}`}
                </button>
              ))}
              {aggregate.cross_server_contributing_servers.map((sid) => (
                <button
                  key={`cross-${sid}`}
                  type="button"
                  className="chip bad"
                  aria-pressed={aggSelectedServer === sid}
                  onClick={() =>
                    setAggSelectedServer((prev) => (prev === sid ? null : sid))
                  }
                >
                  {`Contributor: ${sid}`}
                </button>
              ))}
            </div>
          )}

          {quarantine && quarantine.total_count > 0 && (
            <div className="agg-quarantine stack" role="status">
              <div className="chips">
                <Chip tone="warn">{`${quarantine.total_count} quarantined excluded`}</Chip>
              </div>
              <ul>
                {Object.entries(quarantine.per_server).map(([sid, q]) => (
                  <li key={sid} className="mono">
                    {`${sid}: ${q.count} excluded (${q.tools.join(", ")}${q.truncated ? ", truncated" : ""})`}
                  </li>
                ))}
              </ul>
            </div>
          )}

          <TrifectaFlowGraph
            ingressCount={aggregate.roles.untrusted_ingress.total_count}
            sensitiveCount={aggregate.roles.sensitive_read.total_count}
            sinkCount={aggregate.roles.outbound_sink.total_count}
            ingressServers={aggregate.roles.untrusted_ingress.servers?.length ?? 0}
            sensitiveServers={aggregate.roles.sensitive_read.servers?.length ?? 0}
            sinkServers={aggregate.roles.outbound_sink.servers?.length ?? 0}
            trifectaComplete={aggregate.trifecta_active}
            exposureMode={aggregate.exposure_mode}
            contributingServers={aggregate.cross_server_contributing_servers}
            localServers={aggregate.local_trifecta_servers}
            serverFilterLabel={aggSelectedServer}
            selectedLeg={aggSelectedLeg}
            onSelectLeg={setAggSelectedLeg}
          />
          {aggSelectedServer && (
            <div className="actions" role="status">
              <small>
                {`Graph above shows global aggregate exposure. Breakdown and findings below are filtered to server "${aggSelectedServer}".`}
              </small>
              <button type="button" onClick={() => setAggSelectedServer(null)}>
                Clear server filter
              </button>
            </div>
          )}
        </section>

        {aggregate.cross_server_example && (
          <section className="card stack" id="agg-example">
            <div className="card-head">
              <h2>Representative cross-server witness</h2>
              <Chip tone="bad">
                {`${aggregate.cross_server_example.distinct_server_count} distinct servers`}
              </Chip>
            </div>
            <small>
              One deterministic representative path showing static capability reachability; not an exhaustive list of tool combinations.
            </small>
            <div className="agg-witness-path">
              {(
                [
                  ["Ingress", aggregate.cross_server_example.untrusted_ingress],
                  ["Sensitive", aggregate.cross_server_example.sensitive_read],
                  ["Sink", aggregate.cross_server_example.outbound_sink],
                ] as const
              ).map(([label, ref], idx) => (
                <Fragment key={label}>
                  {idx > 0 && <span aria-hidden="true">→</span>}
                  <button
                    type="button"
                    className="agg-witness-node"
                    onClick={() =>
                      setAggSelectedServer((prev) =>
                        prev === ref.server_id ? null : ref.server_id,
                      )
                    }
                  >
                    <small>{label}</small>
                    <strong className="mono">{ref.virtual_name}</strong>
                    <span className="muted mono">{`${ref.server_id} · ${ref.native_name}`}</span>
                  </button>
                </Fragment>
              ))}
            </div>
          </section>
        )}

        <section className="card stack" id="agg-servers">
          <div className="card-head">
            <h2>Per-server exposure</h2>
            {aggSelectedServer && (
              <button
                type="button"
                className="chip info"
                onClick={() => setAggSelectedServer(null)}
              >
                {`Server: ${aggSelectedServer} ×`}
              </button>
            )}
          </div>
          <div className="findings-wrap">
            <table className="agg-server-table">
              <thead>
                <tr>
                  <th scope="col">Server</th>
                  <th scope="col">Tools</th>
                  <th scope="col">Trifecta</th>
                  <th scope="col">Risk</th>
                  <th scope="col">Ing</th>
                  <th scope="col">Sen</th>
                  <th scope="col">Sink</th>
                  <th scope="col">Exec</th>
                  <th scope="col">Unguard</th>
                  <th scope="col">Mut</th>
                  <th scope="col">Warn</th>
                </tr>
              </thead>
              <tbody>
                {servers.map((srv) => {
                  const isSelected = aggSelectedServer === srv.server_id;
                  return (
                    <tr
                      key={srv.server_id}
                      data-selected={isSelected ? "true" : undefined}
                      onClick={() =>
                        setAggSelectedServer((prev) =>
                          prev === srv.server_id ? null : srv.server_id,
                        )
                      }
                    >
                      <td>
                        <button
                          type="button"
                          className="server-id-btn mono"
                          aria-pressed={isSelected}
                          onClick={(e) => {
                            e.stopPropagation();
                            setAggSelectedServer((prev) =>
                              prev === srv.server_id ? null : srv.server_id,
                            );
                          }}
                        >
                          {srv.server_id}
                        </button>
                      </td>
                      <td className="mono">{srv.eligible_tool_count}</td>
                      <td>
                        <Chip tone={srv.trifecta_active ? "warn" : ""}>
                          {srv.trifecta_active ? "local" : "no"}
                        </Chip>
                      </td>
                      <td className="mono">{srv.risk_score}</td>
                      <td className="mono">{srv.roles.untrusted_ingress.total_count}</td>
                      <td className="mono">{srv.roles.sensitive_read.total_count}</td>
                      <td className="mono">{srv.roles.outbound_sink.total_count}</td>
                      <td className="mono">{srv.roles.execution_risk.total_count}</td>
                      <td className="mono">{srv.roles.unguarded_sink.total_count}</td>
                      <td className="mono">{srv.roles.mutation_review.total_count}</td>
                      <td className="mono">{srv.mcp03_findings.total_finding_count}</td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        </section>

        <section className="card stack" id="agg-roles">
          <div className="card-head">
            <h2>
              {filteredServerReport
                ? `Role counts & witnesses (${filteredServerReport.server_id})`
                : "Aggregate role counts & witnesses"}
            </h2>
            <div className="actions">
              {activeRoleMeta && (
                <button
                  type="button"
                  className="chip info"
                  onClick={() => setAggSelectedLeg(null)}
                >
                  {`${activeRoleMeta.title} ×`}
                </button>
              )}
            </div>
          </div>
          <div className="agg-role-grid">
            {AGGREGATE_ROLE_META.map(({ key, title, leg }) => {
              const role = rolesSource[key];
              const highlighted = leg !== undefined && aggSelectedLeg === leg;
              const dimmed =
                aggSelectedLeg !== null && leg !== undefined && !highlighted;
              const serverCount = !filteredServerReport ? role.servers?.length : undefined;
              return (
                <div
                  key={key}
                  className="role-group"
                  data-leg={leg}
                  data-highlighted={highlighted ? "true" : undefined}
                  data-dimmed={dimmed ? "true" : undefined}
                >
                  <div className="card-head">
                    <h3>{title}</h3>
                    <Chip tone={role.total_count > 0 && key === "execution_risk" ? "bad" : role.total_count > 0 && (key === "unguarded_sink" || key === "outbound_sink") ? "warn" : ""}>
                      {serverCount !== undefined
                        ? `${role.total_count} (${serverCount} srv)`
                        : String(role.total_count)}
                    </Chip>
                  </div>
                  {role.witnesses.length ? (
                    <ul>
                      {role.witnesses.map((ref) => (
                        <li key={ref.virtual_name} className="mono" title={`server: ${ref.server_id} · native: ${ref.native_name}`}>
                          {`${ref.virtual_name}`}
                          <small className="muted">{` (${ref.server_id})`}</small>
                        </li>
                      ))}
                    </ul>
                  ) : (
                    <p className="muted">None detected</p>
                  )}
                  {role.truncated && (
                    <small className="warn" role="status">
                      {`Showing ${role.witnesses.length} of ${role.total_count} witnesses (truncated — list is incomplete)`}
                    </small>
                  )}
                </div>
              );
            })}
          </div>
        </section>

        <section className="card stack" id="agg-findings">
          <div className="card-head">
            <h2>
              {filteredServerReport
                ? `Sanitized MCP03 findings (${filteredServerReport.server_id})`
                : "Sanitized MCP03 findings"}
            </h2>
            <Chip tone={findingsSource.total_finding_count > 0 ? "warn" : "info"}>
              {`${findingsSource.total_finding_count} findings · ${findingsSource.affected_tool_count} tools`}
            </Chip>
          </div>
          {findingsSource.truncated && (
            <small className="warn" role="status">
              {`Showing ${findingsSource.entries.length} of ${findingsSource.total_finding_count} sanitized findings (truncated).`}
            </small>
          )}
          {activeRoleMeta && rolesSource[activeRoleMeta.key].truncated && (
            <small className="warn" role="status">
              {`Witness list for ${activeRoleMeta.title} is truncated (${rolesSource[activeRoleMeta.key].witnesses.length} of ${rolesSource[activeRoleMeta.key].total_count}); findings filter reflects only displayed witnesses, not the complete role set.`}
            </small>
          )}
          {visibleAggFindings.length ? (
            <div className="findings-wrap">
              <table className="findings">
                <thead>
                  <tr>
                    <th scope="col" className="col-severity">Server</th>
                    <th scope="col" className="col-tool">Tool</th>
                    <th scope="col" className="col-path">Field</th>
                    <th scope="col" className="col-finding">Sanitized finding</th>
                  </tr>
                </thead>
                <tbody>
                  {visibleAggFindings.map((row, idx) => (
                    <tr key={`${row.virtual_name}-${row.field}-${idx}`}>
                      <td className="mono col-severity">{row.server_id}</td>
                      <td className="mono col-tool" title={`native: ${row.native_name}`}>
                        {row.virtual_name}
                      </td>
                      <td className="mono col-path">{row.field}</td>
                      <td className="col-finding">{row.finding}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          ) : (
            <p className="muted">
              {activeRoleMeta
                ? `No sanitized findings matched the selected role witnesses (${activeRoleMeta.title}).`
                : "No sanitized MCP03 metadata findings reported."}
            </p>
          )}
        </section>

        <section className="card stack" id="agg-suggestions">
          <div className="card-head">
            <h2>Suggested capability roles (non-deployable)</h2>
            <div className="actions">
              <Chip tone="warn">is_runtime_policy: false</Chip>
              <button
                type="button"
                onClick={() => coordinator.openExplicitDrawer(onOpenDrawer)}
              >
                Raw JSON
              </button>
            </div>
          </div>
          <p className="agg-disclosure" role="note">
            {aggResult.policy_notice} Only exact canonical argument labels are shown; private or non-canonical schema property names are suppressed.
          </p>
          <Facts
            entries={ARG_KEY_LABELS.map(({ key, label }) => [
              label,
              formatArgKeySummary(suggested_roles.aggregate_arg_keys[key]),
            ])}
          />
          {Object.entries(suggested_roles.per_server)
            .filter(([sid]) => !aggSelectedServer || sid === aggSelectedServer)
            .map(([sid, info]) => {
              const srvStats = serverMetaMap.get(sid);
              return (
                <details key={sid} className="agg-server-suggestion">
                  <summary className="mono">
                    {`${sid} · ${srvStats?.eligible_tool_count ?? 0} tools`}
                  </summary>
                  <div className="details-body stack">
                    <Facts
                      entries={[
                        [
                          "Ingress tools",
                          `${info.untrusted_ingress_tools.tools.join(", ") || "none"} (${info.untrusted_ingress_tools.total_count} total${info.untrusted_ingress_tools.truncated ? ", truncated" : ""})`,
                        ],
                        [
                          "Sensitive tools",
                          `${info.sensitive_read_tools.tools.join(", ") || "none"} (${info.sensitive_read_tools.total_count} total${info.sensitive_read_tools.truncated ? ", truncated" : ""})`,
                        ],
                        [
                          "Sink tools",
                          `${info.outbound_sink_tools.tools.join(", ") || "none"} (${info.outbound_sink_tools.total_count} total${info.outbound_sink_tools.truncated ? ", truncated" : ""})`,
                        ],
                        ...ARG_KEY_LABELS.map(({ key, label }) => [
                          label,
                          formatArgKeySummary(info[key]),
                        ] as [string, string]),
                      ]}
                    />
                  </div>
                </details>
              );
            })}
        </section>

        <BehaviorPolicyPanel
          idPrefix="agg"
          modeLabel="aggregate"
          state={multiReviewState}
          previewDigest={multiReview.currentPreviewDigest()}
          confirmedArtifact={multiReview.canExportConfirmed()}
          onToggleRole={(sid, name, role) => multiReview.toggleToolRole(sid, name, role)}
          onToggleBlocked={(sid, name) => multiReview.toggleToolBlocked(sid, name)}
          onSwitchMode={(nextMode, format) =>
            void multiReview.switchEditorMode(nextMode, format, (payload) =>
              apiFetch<BehaviorPolicyValidateResponse>("/policy/behavior/validate", {
                method: "POST",
                body: payload,
                acceptStatuses: [409],
              }),
            )
          }
          onSetRawText={(text) => multiReview.setRawText(text)}
          onSetReviewerLabel={(label) => multiReview.setReviewerLabel(label)}
          onSetReviewNotes={(notes) => multiReview.setReviewNotes(notes)}
          onSetAckChecked={(checked) => multiReview.setAckChecked(checked)}
          onValidate={() =>
            void multiReview.runValidate((payload) =>
              apiFetch<BehaviorPolicyValidateResponse>("/policy/behavior/validate", {
                method: "POST",
                body: payload,
                acceptStatuses: [409],
              }),
            )
          }
          onConfirmReview={() =>
            void multiReview.runConfirmReview((payload) =>
              apiFetch<BehaviorPolicyValidateResponse>("/policy/behavior/validate", {
                method: "POST",
                body: payload,
                acceptStatuses: [409],
              }),
            )
          }
          onToast={onToast}
        />
      </>
    );
  };

  return (
    <section
      className="workspace"
      id="trifecta"
      aria-labelledby="manifest-title"
      hidden={hidden}
    >
      <div className="heading">
        <div>
          <h1 id="manifest-title">Manifest &amp; Trifecta</h1>
          <p>
            Inspect a tool catalog for sensitive capabilities and metadata
            poisoning.
          </p>
        </div>
        <div
          className="segments"
          role="group"
          aria-label="Manifest audit mode"
        >
          <button
            id="audit-mode-single"
            type="button"
            aria-pressed={mode === "single"}
            onClick={() => switchMode("single")}
          >
            Single-server
          </button>
          <button
            id="audit-mode-multi"
            type="button"
            aria-pressed={mode === "multi"}
            onClick={() => switchMode("multi")}
          >
            Multi-server
          </button>
        </div>
      </div>

      <SplitPane
        id="trifecta-split"
        className="trifecta-split"
        storageKey="mora.split.trifecta"
        defaultRatio={0.42}
        minLeftPx={260}
        minRightPx={320}
        ariaLabel="Resize catalog editor and Trifecta findings"
        left={
          mode === "single" ? (
            <section className="card stack">
              <div className="catalog-editor stack">
                <div className="card-head">
                  <label htmlFor="catalog">
                    <strong>tools/list JSON</strong>
                  </label>
                  <div className="actions">
                    <button type="button" id="sample" onClick={loadSample}>
                      Load sample
                    </button>
                    <button
                      type="button"
                      className="primary"
                      id="audit"
                      onClick={() => void auditCatalog()}
                    >
                      Audit manifest
                    </button>
                  </div>
                </div>
                <textarea
                  id="catalog"
                  rows={6}
                  spellCheck={false}
                  placeholder='{"tools": []}'
                  value={catalogText}
                  onChange={(e) => {
                    setCatalogSource("Edited catalog");
                    setCatalogText(e.target.value);
                    invalidate();
                  }}
                />
              </div>
              <div className="catalog-status">
                <small id="catalog-source">{catalogSource}</small>
                <span id="audit-state" role="status">
                  {statusText}
                </span>
              </div>
            </section>
          ) : (
            <section className="card stack">
              <div className="catalog-editor stack">
                <div className="card-head">
                  <label htmlFor="aggregate-catalog">
                    <strong>Multi-server manifest JSON</strong>
                  </label>
                  <div className="actions">
                    <button
                      type="button"
                      id="agg-sample"
                      onClick={loadAggregateSample}
                    >
                      Load 3-server sample
                    </button>
                    <button
                      type="button"
                      className="primary"
                      id="agg-audit"
                      disabled={aggLoading}
                      onClick={() => void auditAggregateCatalog()}
                    >
                      Audit aggregate
                    </button>
                  </div>
                </div>
                <textarea
                  id="aggregate-catalog"
                  rows={10}
                  spellCheck={false}
                  placeholder='{"servers": [{"server_id": "docs", "tools": []}]}'
                  value={aggText}
                  onChange={(e) => {
                    setAggSource("Edited multi-server manifest");
                    setAggText(e.target.value);
                    invalidateAggregate();
                  }}
                />
              </div>
              <div className="catalog-status">
                <small id="agg-catalog-source">
                  {aggSource || "Offline analysis only (max 32 servers, 1,024 routes, 2 MiB)."}
                </small>
                <span id="agg-audit-state" role="status" aria-busy={aggLoading}>
                  {aggStatusText}
                </span>
              </div>
            </section>
          )
        }
        right={
          <div id="manifest-result" className="stack">
            {mode === "single" ? renderSingleRight() : renderAggregateRight()}
          </div>
        }
      />
    </section>
  );
}
