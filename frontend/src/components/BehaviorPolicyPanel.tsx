import { useEffect, useMemo, useState } from "react";
import { CodeViewer } from "./CodeViewer";
import { Chip, Facts } from "./Primitives";
import type { FactEntry } from "./Primitives";
import type {
  BehaviorPolicyDoc,
  BehaviorPolicyValidateResponse,
  CandidatePolicyPayload,
  ReviewedPolicyArtifact,
} from "../types/api";
import type { BehaviorToolRole } from "../types/workbench";
import {
  MAX_BEHAVIOR_POLICY_BYTES,
  behaviorPolicyStartupCommands,
  utf8ByteLength,
} from "../utils/behaviorPolicyReview";
import type {
  BehaviorPolicyReviewState,
  PolicyEditorFormat,
  PolicyEditorMode,
} from "../utils/behaviorPolicyReview";
import { downloadFile, shortDigest } from "../utils/workbench";

const TOOL_ROLE_OPTIONS: Array<{ key: BehaviorToolRole; label: string }> = [
  { key: "untrusted_ingress", label: "Ingress" },
  { key: "sensitive_read", label: "Sensitive" },
  { key: "outbound_sink", label: "Sink" },
];

const PENDING_CHECK_LABELS: Record<string, string> = {
  server_scope: "Server scope",
  operational_egress: "Operational egress",
  reserved_names: "Reserved/decoy names",
  catalog_drift: "Live catalog drift",
};

const TOOLS_PAGE_SIZE = 50;

export interface BehaviorPolicyPanelProps {
  idPrefix: string;
  modeLabel: string;
  state: BehaviorPolicyReviewState;
  previewDigest: string | null;
  confirmedArtifact: ReviewedPolicyArtifact | null;
  onToggleRole: (serverId: string, nativeName: string, role: BehaviorToolRole) => void;
  onToggleBlocked: (serverId: string, nativeName: string) => void;
  onSwitchMode: (mode: PolicyEditorMode, format?: PolicyEditorFormat) => void;
  onSetRawText: (text: string) => void;
  onSetReviewerLabel: (label: string) => void;
  onSetReviewNotes: (notes: string) => void;
  onSetAckChecked: (checked: boolean) => void;
  onValidate: () => void;
  onConfirmReview: () => void;
  onToast: (message: string) => void;
}

function candidateDownloadFilename(idPrefix: string): string {
  return idPrefix === "agg"
    ? "mora-aggregate-candidate-policy.toml"
    : "mora-candidate-policy.toml";
}

function reviewedDownloadFilename(idPrefix: string): string {
  return idPrefix === "agg"
    ? "mora-aggregate-reviewed-policy.toml"
    : "mora-reviewed-policy.toml";
}

function formatSuppressedCounts(meta: CandidatePolicyPayload): string {
  const counts = meta.suppressed_arg_keys_count;
  const parts = Object.entries(counts)
    .filter(([, count]) => count > 0)
    .map(([key, count]) => `${key.replace("_arg_keys", "")}: ${count}`);
  if (meta.total_suppressed_arg_keys === 0) return "0 suppressed";
  return `${meta.total_suppressed_arg_keys} suppressed (${parts.join(", ")})`;
}

function formatUnpinnedCounts(
  total: number,
  perServer: Record<string, number>,
): string {
  if (total === 0) return "0 unpinned (all definitions pinned)";
  const parts = Object.entries(perServer)
    .filter(([, count]) => count > 0)
    .map(([sid, count]) => `${sid}: ${count}`);
  return `${total} unpinned${parts.length ? ` (${parts.join(", ")})` : ""}`;
}

function countUnpinnedFromDoc(doc: BehaviorPolicyDoc): {
  total: number;
  perServer: Record<string, number>;
} {
  const perServer: Record<string, number> = {};
  let total = 0;
  for (const srv of doc.servers) {
    const missing = Object.keys(srv.tools).filter(
      (name) => !(name in srv.expected_tool_digests),
    ).length;
    perServer[srv.server_id] = missing;
    total += missing;
  }
  return { total, perServer };
}

function formatProvenance(doc: BehaviorPolicyDoc): string {
  const src = doc.source;
  if (!src) return "None (hand-authored or omitted)";
  return `${src.origin} · v${src.analyzer_version} · ${src.tool_count} tool(s)${
    src.manifest_sha256 ? ` · ${shortDigest(src.manifest_sha256)}` : ""
  }`;
}

export function BehaviorPolicyPanel({
  idPrefix,
  modeLabel,
  state,
  previewDigest,
  confirmedArtifact,
  onToggleRole,
  onToggleBlocked,
  onSwitchMode,
  onSetRawText,
  onSetReviewerLabel,
  onSetReviewNotes,
  onSetAckChecked,
  onValidate,
  onConfirmReview,
  onToast,
}: BehaviorPolicyPanelProps) {
  const [selectedServer, setSelectedServer] = useState<string>("__all__");
  const [toolFilter, setToolFilter] = useState("");
  const [showAllTools, setShowAllTools] = useState(false);

  const meta = state.candidateMeta;
  const draft = state.draftDoc;
  const validation = state.validation;
  const validationCurrent =
    validation !== null && state.validationRevision === state.revision;
  const currentValidatedDoc: BehaviorPolicyDoc | null =
    confirmedArtifact?.json ??
    (validationCurrent && validation?.valid ? validation.normalized?.json ?? null : null);

  const activeBytes = useMemo(
    () => utf8ByteLength(state.activeContent),
    [state.activeContent],
  );
  const exceedsPolicyBytes = activeBytes > MAX_BEHAVIOR_POLICY_BYTES;

  // Keep selected server valid if manifest or converted policy changes.
  useEffect(() => {
    if (!draft) {
      setSelectedServer("__all__");
      return;
    }
    if (
      selectedServer !== "__all__" &&
      !draft.servers.some((s) => s.server_id === selectedServer)
    ) {
      setSelectedServer("__all__");
    }
    setShowAllTools(false);
  }, [draft, selectedServer]);

  const allToolRows = useMemo(() => {
    if (!draft) return [];
    const query = toolFilter.trim().toLowerCase();
    const rows: Array<{
      serverId: string;
      nativeName: string;
      roles: BehaviorToolRole[];
      blocked: boolean;
      pinnedDigest: string | undefined;
      reviewFlags: string[];
      cap: { arg: string; max: number } | undefined;
      onMissing: string;
      onDrift: string;
    }> = [];
    for (const server of draft.servers) {
      if (selectedServer !== "__all__" && server.server_id !== selectedServer) {
        continue;
      }
      for (const [nativeName, rule] of Object.entries(server.tools)) {
        if (
          query &&
          !nativeName.toLowerCase().includes(query) &&
          !server.server_id.toLowerCase().includes(query)
        ) {
          continue;
        }
        rows.push({
          serverId: server.server_id,
          nativeName,
          roles: rule.roles,
          blocked: rule.blocked,
          pinnedDigest: server.expected_tool_digests[nativeName],
          reviewFlags: rule.review_flags ?? [],
          cap: rule.tainted_numeric_caps,
          onMissing: server.on_missing_tool,
          onDrift: server.on_definition_drift,
        });
      }
    }
    return rows;
  }, [draft, selectedServer, toolFilter]);

  const visibleRows = showAllTools
    ? allToolRows
    : allToolRows.slice(0, TOOLS_PAGE_SIZE);
  const hiddenRowCount = allToolRows.length - visibleRows.length;

  const canDownloadCandidate = Boolean(
    !state.transitioning &&
      !state.validating &&
      ((validationCurrent &&
        validation?.valid &&
        validation.state === "candidate" &&
        validation.normalized?.json.source &&
        validation.normalized?.toml) ||
        (state.isUnmodifiedCandidate && meta?.available && meta.toml)),
  );

  const downloadCandidateToml = () => {
    const toml =
      validationCurrent &&
      validation?.valid &&
      validation.state === "candidate" &&
      validation.normalized?.json.source &&
      validation.normalized?.toml
        ? validation.normalized.toml
        : state.isUnmodifiedCandidate
          ? meta?.toml
          : null;
    if (!toml) {
      onToast("Validate the current draft before downloading its candidate TOML.");
      return;
    }
    downloadFile(candidateDownloadFilename(idPrefix), toml, "application/toml;charset=utf-8");
    onToast("Candidate TOML downloaded (non-activatable).");
  };

  const downloadReviewedToml = () => {
    if (!confirmedArtifact) {
      onToast("Confirm review on the current validated snapshot before exporting.");
      return;
    }
    downloadFile(
      reviewedDownloadFilename(idPrefix),
      confirmedArtifact.toml,
      "application/toml;charset=utf-8",
    );
    onToast("Reviewed TOML exported.");
  };

  const copyText = async (text: string, label: string) => {
    try {
      await navigator.clipboard.writeText(text);
      onToast(`${label} copied.`);
    } catch {
      onToast(`Clipboard unavailable. Copy the ${label.toLowerCase()} manually.`);
    }
  };

  if (!meta && !state.initialized) {
    return null;
  }

  const renderDiagnostics = (
    diagnostics: BehaviorPolicyValidateResponse["diagnostics"],
    truncated: boolean,
  ) => {
    if (!diagnostics.length) return null;
    return (
      <div className="findings-wrap">
        <table className="findings policy-diag-table">
          <thead>
            <tr>
              <th scope="col" className="col-severity">Code</th>
              <th scope="col" className="col-path">Path</th>
              <th scope="col" className="col-finding">Diagnostic</th>
            </tr>
          </thead>
          <tbody>
            {diagnostics.map((diag, idx) => (
              <tr key={`${diag.code}-${diag.path}-${idx}`}>
                <td className="mono col-severity">
                  <Chip tone="bad">{diag.code}</Chip>
                </td>
                <td className="mono col-path">{diag.path}</td>
                <td className="col-finding">{diag.message}</td>
              </tr>
            ))}
          </tbody>
        </table>
        {truncated && (
          <small className="warn" role="status">
            Additional diagnostics were omitted due to response bounds.
          </small>
        )}
      </div>
    );
  };

  const candidateAvailable = Boolean(meta?.available && draft);
  const canOpenStructured = Boolean(
    candidateAvailable ||
      draft ||
      state.rawMode ||
      (validationCurrent && validation?.valid && validation.normalized?.json),
  );
  const busy = state.validating || state.confirming || state.transitioning;

  const statusChip = confirmedArtifact ? (
    <Chip tone="good">reviewed · offline confirmed</Chip>
  ) : validationCurrent && validation?.valid ? (
    validation.state === "reviewed" ? (
      <Chip tone="info">reviewed · offline valid</Chip>
    ) : currentValidatedDoc && !currentValidatedDoc.source ? (
      <Chip tone="warn">source-free · review draft</Chip>
    ) : (
      <Chip tone="warn">candidate · non-activatable</Chip>
    )
  ) : validationCurrent && validation && !validation.valid ? (
    <Chip tone="bad">validation failed</Chip>
  ) : state.isUnmodifiedCandidate && candidateAvailable ? (
    <Chip tone="warn">candidate · non-activatable</Chip>
  ) : state.initialized ? (
    <Chip tone="warn">edits pending validation</Chip>
  ) : (
    <Chip tone="bad">candidate unavailable</Chip>
  );

  // Current policy facts are derived strictly from the validated/confirmed snapshot
  // (never stale candidateMeta or outdated draftDoc while raw content may differ).
  const currentFacts: FactEntry[] = currentValidatedDoc
    ? (() => {
        const pins = countUnpinnedFromDoc(currentValidatedDoc);
        const totalTools = currentValidatedDoc.servers.reduce(
          (sum, srv) => sum + Object.keys(srv.tools).length,
          0,
        );
        return [
          [
            "Current scope servers",
            currentValidatedDoc.servers.map((s) => s.server_id).join(", "),
          ],
          ["Current policy state", currentValidatedDoc.state],
          ["Current policy ID", currentValidatedDoc.policy_id ?? "none"],
          ["Current tools", String(totalTools)],
          ["Unknown tools", "deny (mandatory in v1)"],
          [
            "Current definition pins",
            formatUnpinnedCounts(pins.total, pins.perServer),
          ],
          ["Current provenance", formatProvenance(currentValidatedDoc)],
          [
            "Inherited baseline",
            "Stage 0A pins, canary scan, egress intersection, delegation & ML",
          ],
        ];
      })()
    : [
        [
          "Current scope servers",
          validationCurrent && validation && !validation.valid
            ? "Unavailable (validation failed)"
            : "Pending server validation",
        ],
        [
          "Current policy ID / tools / pins",
          validationCurrent && validation && !validation.valid
            ? "Unavailable (validation failed)"
            : "Pending server validation",
        ],
        [
          "Current provenance",
          validationCurrent && validation && !validation.valid
            ? "Unavailable (validation failed)"
            : "Pending server validation",
        ],
        ["Unknown tools", "deny (mandatory in v1)"],
        [
          "Inherited baseline",
          "Stage 0A pins, canary scan, egress intersection, delegation & ML",
        ],
      ];

  const isStaleMessage =
    !validationCurrent &&
    !busy &&
    state.initialized &&
    !state.validationError &&
    !state.transitionError;

  const confirmEnabled = Boolean(
    previewDigest &&
      state.reviewerLabel.trim().length > 0 &&
      state.ackChecked &&
      !busy,
  );

  const cliFilename = reviewedDownloadFilename(idPrefix);

  return (
    <section
      className="card stack policy-review-section"
      id={`${idPrefix}-behavior-policy`}
      aria-labelledby={`${idPrefix}-bp-title`}
    >
      <div className="card-head trifecta-card-head">
        <div>
          <h2 id={`${idPrefix}-bp-title`}>
            {`Behavioral policy lifecycle (${modeLabel})`}
          </h2>
          <p className="muted">
            Offline candidate inspection, review acknowledgement, and export — Workbench never activates live enforcement.
          </p>
        </div>
        <div className="trifecta-header-actions">
          {statusChip}
          <div className="segments" role="group" aria-label="Policy editor mode">
            <button
              id={`${idPrefix}-bp-mode-structured`}
              type="button"
              disabled={busy || !canOpenStructured}
              aria-pressed={!state.rawMode}
              onClick={() => onSwitchMode("structured")}
            >
              Structured
            </button>
            <button
              id={`${idPrefix}-bp-mode-raw`}
              type="button"
              disabled={busy}
              aria-pressed={state.rawMode}
              onClick={() => onSwitchMode("raw", state.rawFormat)}
            >
              Raw TOML/JSON
            </button>
          </div>
        </div>
      </div>

      {!candidateAvailable && meta && !state.rawMode && (
        <div className="policy-banner policy-banner-bad stack" role="alert">
          <p>
            <strong>Candidate generation failed: </strong>
            {meta.error || "No partial candidate policy was emitted."}
          </p>
          {renderDiagnostics(meta.diagnostics, meta.truncated)}
          <div className="actions">
            <button
              type="button"
              disabled={busy}
              onClick={() => onSwitchMode("raw", "toml")}
            >
              Open raw validator
            </button>
          </div>
        </div>
      )}

      {state.initialized && !confirmedArtifact && (
        <p className="policy-banner policy-banner-warn" role="note">
          <strong>Candidate only (non-activatable): </strong>
          Gateway startup rejects <code>state = &quot;candidate&quot;</code> artifacts.
          Validate edits on the server, inspect the current validated summary below, then explicitly confirm
          acknowledgement bound to the preview <code>policy_digest</code>.
        </p>
      )}

      {state.initialized && (
        <div className="stack" id={`${idPrefix}-bp-current-summary`}>
          <div className="card-head">
            <h3>Current edited policy summary</h3>
            <small className={currentValidatedDoc ? "good" : "warn"}>
              {currentValidatedDoc
                ? "Verified from current server-validated snapshot"
                : "Validate current content to refresh authoritative scope & facts"}
            </small>
          </div>
          <Facts entries={currentFacts} />
          {currentValidatedDoc && (
            <div className="stack">
              {currentValidatedDoc.servers.map((srv) => (
                <small key={srv.server_id} className="muted mono">
                  {`${srv.server_id}: on_unknown_tool=${srv.on_unknown_tool} · on_missing_tool=${srv.on_missing_tool} · on_definition_drift=${srv.on_definition_drift}` +
                    (srv.allowed_domains !== undefined
                      ? ` · allowed_domains=[${srv.allowed_domains.join(",")}]`
                      : "") +
                    (srv.allowed_email_domains !== undefined
                      ? ` · allowed_email_domains=[${srv.allowed_email_domains.join(",")}]`
                      : "")}
                </small>
              ))}
            </div>
          )}
        </div>
      )}

      {meta && meta.available && (
        <details className="agg-server-suggestion" id={`${idPrefix}-bp-origin-meta`}>
          <summary>
            {`Original generated candidate metadata (${meta.server_ids.join(", ")})`}
          </summary>
          <div className="details-body stack">
            <small className="muted">
              From initial manifest audit only. May differ from your current edited policy above.
            </small>
            <Facts
              entries={[
                ["Original scope servers", meta.server_ids.join(", ")],
                ["Suppressed custom keys", formatSuppressedCounts(meta)],
                [
                  "Original definition pins",
                  formatUnpinnedCounts(meta.total_unpinned_tools, meta.unpinned_counts),
                ],
                ...(meta.json
                  ? ([["Original provenance", formatProvenance(meta.json)]] as FactEntry[])
                  : []),
              ]}
            />
          </div>
        </details>
      )}

      {meta && meta.available && meta.warnings.length > 0 && (
        <div className="policy-warnings stack" role="status">
          <strong>Original generation warnings</strong>
          <ul>
            {meta.warnings.map((warning, idx) => (
              <li key={idx}>{warning}</li>
            ))}
          </ul>
        </div>
      )}

      {state.transitionError && (
        <div className="policy-banner policy-banner-bad" id={`${idPrefix}-bp-transition-error`} role="alert">
          <strong>Mode switch refused: </strong>
          {state.transitionError}
        </div>
      )}

      {!state.rawMode && draft && (
        <div className="stack">
          <div className="policy-toolbar">
            {draft.servers.length > 1 && (
              <select
                id={`${idPrefix}-bp-server-select`}
                className="server-filter-select"
                aria-label="Filter policy tools by server"
                value={selectedServer}
                onChange={(e) => setSelectedServer(e.target.value)}
              >
                <option value="__all__">{`All servers (${draft.servers.length})`}</option>
                {draft.servers.map((srv) => (
                  <option key={srv.server_id} value={srv.server_id}>
                    {`${srv.server_id} (${Object.keys(srv.tools).length})`}
                  </option>
                ))}
              </select>
            )}
            <input
              id={`${idPrefix}-bp-tool-filter`}
              type="search"
              placeholder="Filter native tool name…"
              aria-label="Filter policy tools"
              value={toolFilter}
              onChange={(e) => setToolFilter(e.target.value)}
            />
            <small className="muted">
              {`${allToolRows.length} ${allToolRows.length === 1 ? "tool" : "tools"} shown`}
            </small>
          </div>

          {visibleRows.length ? (
            <div className="findings-wrap policy-table-wrap">
              <table className="policy-tools-table">
                <thead>
                  <tr>
                    {draft.servers.length > 1 && <th scope="col">Server</th>}
                    <th scope="col">Native tool</th>
                    <th scope="col">Roles (click to edit)</th>
                    <th scope="col">Blocked</th>
                    <th scope="col">Pin</th>
                    <th scope="col">Flags / Cap</th>
                  </tr>
                </thead>
                <tbody>
                  {visibleRows.map((row) => {
                    const rowKey = `${row.serverId}::${row.nativeName}`;
                    return (
                      <tr key={rowKey} data-blocked={row.blocked ? "true" : undefined}>
                        {draft.servers.length > 1 && (
                          <td className="mono policy-cell-server">{row.serverId}</td>
                        )}
                        <td className="mono policy-cell-tool" title={`${row.serverId} / ${row.nativeName}`}>
                          {row.nativeName}
                        </td>
                        <td>
                          <div className="policy-role-toggles" role="group" aria-label={`Roles for ${row.serverId} ${row.nativeName}`}>
                            {TOOL_ROLE_OPTIONS.map(({ key, label }) => {
                              const active = row.roles.includes(key);
                              return (
                                <button
                                  key={key}
                                  type="button"
                                  disabled={busy}
                                  className={`policy-role-btn${active ? " active" : ""}`}
                                  aria-pressed={active}
                                  onClick={() => onToggleRole(row.serverId, row.nativeName, key)}
                                >
                                  {label}
                                </button>
                              );
                            })}
                          </div>
                        </td>
                        <td>
                          <button
                            type="button"
                            disabled={busy}
                            className={`policy-role-btn${row.blocked ? " blocked" : ""}`}
                            aria-pressed={row.blocked}
                            aria-label={`Block ${row.serverId} ${row.nativeName}`}
                            onClick={() => onToggleBlocked(row.serverId, row.nativeName)}
                          >
                            {row.blocked ? "Blocked" : "Allowed"}
                          </button>
                        </td>
                        <td className="mono policy-cell-pin">
                          {row.pinnedDigest ? (
                            <Chip tone="good" title={row.pinnedDigest}>
                              {`pinned ${row.pinnedDigest.slice(7, 15)}`}
                            </Chip>
                          ) : (
                            <Chip tone="warn">unpinned</Chip>
                          )}
                        </td>
                        <td className="policy-cell-flags">
                          <div className="chips">
                            {row.reviewFlags.map((flag) => (
                              <Chip key={flag} tone={flag === "execution_risk" ? "bad" : "warn"}>
                                {flag}
                              </Chip>
                            ))}
                            {row.cap && (
                              <Chip tone="info">{`cap ${row.cap.arg}<=${row.cap.max}`}</Chip>
                            )}
                            {!row.reviewFlags.length && !row.cap && (
                              <span className="muted">—</span>
                            )}
                          </div>
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          ) : (
            <p className="muted">No tools match the current filter.</p>
          )}

          {hiddenRowCount > 0 && (
            <div className="actions">
              <small className="muted">
                {`Showing ${visibleRows.length} of ${allToolRows.length} tools for responsiveness.`}
              </small>
              <button type="button" onClick={() => setShowAllTools(true)}>
                {`Show all ${allToolRows.length}`}
              </button>
            </div>
          )}
        </div>
      )}

      {state.rawMode && (
        <div className="stack">
          <div className="card-head">
            <label htmlFor={`${idPrefix}-bp-raw-editor`}>
              <strong>Raw behavioral policy input</strong>
            </label>
            <div className="segments" role="group" aria-label="Raw policy format">
              {(["toml", "json"] as const).map((fmt) => (
                <button
                  key={fmt}
                  id={`${idPrefix}-bp-raw-${fmt}`}
                  type="button"
                  disabled={busy}
                  aria-pressed={state.rawFormat === fmt}
                  onClick={() => onSwitchMode("raw", fmt)}
                >
                  {fmt.toUpperCase()}
                </button>
              ))}
            </div>
          </div>
          <textarea
            id={`${idPrefix}-bp-raw-editor`}
            className="policy-raw-editor"
            rows={10}
            spellCheck={false}
            disabled={state.transitioning}
            value={state.rawText}
            placeholder={
              state.rawFormat === "toml"
                ? 'artifact_kind = "mora.behavior_policy"\nschema_version = 1\nstate = "candidate"'
                : '{"artifact_kind":"mora.behavior_policy","schema_version":1,"state":"candidate","servers":[]}'
            }
            onChange={(e) => onSetRawText(e.target.value)}
          />
          {draft && !draft.source && (
            <small className="muted">
              To edit this source-free import in Raw, set its state to candidate and remove its review section.
              Validate the draft and confirm a fresh review to export it.
            </small>
          )}
        </div>
      )}

      <div className="actions policy-actions">
        <button
          id={`${idPrefix}-bp-validate`}
          type="button"
          className="primary"
          disabled={busy || !state.activeContent.trim()}
          onClick={onValidate}
        >
          {state.validating
            ? "Validating…"
            : state.transitioning
              ? "Converting…"
              : "Validate preview"}
        </button>
        <button
          id={`${idPrefix}-bp-download-candidate`}
          type="button"
          disabled={!canDownloadCandidate}
          onClick={downloadCandidateToml}
        >
          Download candidate TOML
        </button>
        {state.initialized && (
          <small className={exceedsPolicyBytes ? "bad mono" : "muted mono"} id={`${idPrefix}-bp-payload-size`}>
            {`${activeBytes.toLocaleString()} / ${MAX_BEHAVIOR_POLICY_BYTES.toLocaleString()} UTF-8 bytes (${state.activeFormat.toUpperCase()})`}
          </small>
        )}
        {isStaleMessage && (
          <small className="warn" role="status">
            Draft edited — validate to refresh summary, digests, and re-enable review confirmation.
          </small>
        )}
      </div>

      {state.validationError && (
        <div className="policy-banner policy-banner-bad" role="alert">
          <strong>Validation error: </strong>
          {state.validationError}
        </div>
      )}

      {validationCurrent && validation && (
        <div className="stack policy-validation-box" id={`${idPrefix}-bp-validation`}>
          <div className="card-head">
            <h3>Server validation preview</h3>
            <div className="chips">
              <Chip tone={validation.offline_valid ? "good" : "bad"}>
                {validation.offline_valid ? "offline valid" : "offline invalid"}
              </Chip>
              <Chip tone={validation.state === "reviewed" ? "info" : "warn"}>
                {`state: ${validation.state ?? "unknown"}`}
              </Chip>
              <Chip tone="warn">runtime eligible: false</Chip>
            </div>
          </div>

          {validation.activation_notice && (
            <p className="muted" role="status">{validation.activation_notice}</p>
          )}

          <Facts
            entries={[
              [
                "policy_digest (review)",
                validation.policy_digest ? (
                  <span title={validation.policy_digest}>{validation.policy_digest}</span>
                ) : (
                  "—"
                ),
              ],
              [
                "artifact_digest (pin)",
                validation.artifact_digest ? (
                  <span title={validation.artifact_digest}>{validation.artifact_digest}</span>
                ) : (
                  "—"
                ),
              ],
              [
                "Pending context checks",
                validation.pending_checks.length
                  ? validation.pending_checks
                      .map((c) => PENDING_CHECK_LABELS[c] ?? c)
                      .join(", ")
                  : "none",
              ],
            ]}
          />
          <small className="muted">{validation.contextual_note}</small>
          {renderDiagnostics(validation.diagnostics, validation.truncated)}
        </div>
      )}

      <div className="stack policy-confirm-box" id={`${idPrefix}-bp-confirm-section`}>
        <div className="card-head">
          <h3>Explicit review acknowledgement</h3>
          <small className="muted">
            Self-reported reviewer label (not authenticated identity)
          </small>
        </div>

        <div className="policy-confirm-fields">
          <label htmlFor={`${idPrefix}-bp-reviewer`}>
            <span>Reviewer label (required)</span>
            <input
              id={`${idPrefix}-bp-reviewer`}
              type="text"
              maxLength={128}
              placeholder="e.g. local-operator"
              value={state.reviewerLabel}
              onChange={(e) => onSetReviewerLabel(e.target.value)}
            />
          </label>
          <label htmlFor={`${idPrefix}-bp-notes`}>
            <span>Review notes (optional)</span>
            <input
              id={`${idPrefix}-bp-notes`}
              type="text"
              maxLength={512}
              placeholder="Optional scope or risk acceptance note"
              value={state.reviewNotes}
              onChange={(e) => onSetReviewNotes(e.target.value)}
            />
          </label>
        </div>

        <label className="switch policy-ack-check" htmlFor={`${idPrefix}-bp-ack-check`}>
          <input
            id={`${idPrefix}-bp-ack-check`}
            type="checkbox"
            checked={state.ackChecked}
            disabled={!previewDigest || busy}
            onChange={(e) => onSetAckChecked(e.target.checked)}
          />
          <span>
            {previewDigest ? (
              <>
                I reviewed this exact snapshot and acknowledge{" "}
                <code title={previewDigest}>{shortDigest(previewDigest)}</code>
              </>
            ) : (
              "Validate the current draft first to bind review acknowledgement to its policy_digest"
            )}
          </span>
        </label>

        <div className="actions">
          <button
            id={`${idPrefix}-bp-confirm-btn`}
            type="button"
            className="primary"
            disabled={!confirmEnabled}
            onClick={onConfirmReview}
          >
            {state.confirming ? "Confirming…" : "Confirm review & build export"}
          </button>
          <button
            id={`${idPrefix}-bp-download-reviewed`}
            type="button"
            disabled={!confirmedArtifact}
            onClick={downloadReviewedToml}
          >
            Download reviewed TOML
          </button>
        </div>

        {(state.confirmError || state.confirmDiagnostics.length > 0) && (
          <div className="policy-banner policy-banner-bad stack" id={`${idPrefix}-bp-confirm-error`} role="alert">
            {state.confirmError && (
              <p>
                <strong>Confirmation failed: </strong>
                {state.confirmError}
              </p>
            )}
            {renderDiagnostics(state.confirmDiagnostics, false)}
          </div>
        )}
      </div>

      {confirmedArtifact && (
        <div
          className="stack policy-banner policy-banner-good"
          id={`${idPrefix}-bp-reviewed-ready`}
          role="status"
        >
          <div className="card-head">
            <h3>Reviewed export ready (bound to confirmed snapshot)</h3>
            <div className="actions">
              <button
                id={`${idPrefix}-bp-copy-pin`}
                type="button"
                onClick={() =>
                  void copyText(confirmedArtifact.artifact_sha256, "Artifact SHA-256 pin")
                }
              >
                Copy pin hex
              </button>
              <button
                id={`${idPrefix}-bp-download-reviewed-banner`}
                type="button"
                onClick={downloadReviewedToml}
              >
                Download reviewed TOML
              </button>
            </div>
          </div>

          <Facts
            entries={[
              ["Reviewed scope servers", confirmedArtifact.json.servers.map((s) => s.server_id).join(", ")],
              ["Reviewed by (self-reported)", confirmedArtifact.reviewed_by],
              ["Reviewed at (UTC)", confirmedArtifact.reviewed_at],
              ["Review notes", confirmedArtifact.notes || "none"],
              ["Acknowledged policy_digest", confirmedArtifact.acknowledged_policy_digest],
              ["Final artifact_digest", confirmedArtifact.artifact_digest],
              ["Startup pin (--behavior-policy-sha256)", confirmedArtifact.artifact_sha256],
            ]}
          />

          <details>
            <summary>Preview reviewed TOML</summary>
            <div className="details-body">
              <CodeViewer
                text={confirmedArtifact.toml.trimEnd()}
                language="toml"
                label="Reviewed behavioral policy TOML"
              />
            </div>
          </details>

          <div className="stack">
            <small className="muted">
              Validate offline against your operational config, then activate explicitly at trusted-host startup using the{" "}
              <strong>artifact_digest</strong> hex (not <code>policy_digest</code>):
            </small>
            <CodeViewer
              text={behaviorPolicyStartupCommands(
                confirmedArtifact, cliFilename,
                idPrefix === "agg" && confirmedArtifact.json.source?.origin === "aggregate_manifest_audit",
              )}
              language="text"
              label="CLI validation and trusted-host startup commands"
            />
          </div>
        </div>
      )}
    </section>
  );
}
