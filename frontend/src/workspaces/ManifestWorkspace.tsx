import { Fragment, useCallback, useEffect, useRef, useState } from "react";
import { apiFetch } from "../api/client";
import { CodeViewer } from "../components/CodeViewer";
import { Chip } from "../components/Primitives";
import { SplitPane } from "../components/SplitPane";
import { TrifectaFlowGraph } from "../components/TrifectaFlowGraph";
import type { TrifectaLeg } from "../components/TrifectaFlowGraph";
import type { ManifestAuditResponse, WorkspaceId } from "../types/api";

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
  const revisionRef = useRef(0);
  const visitedRef = useRef(false);

  const [catalogText, setCatalogText] = useState("");
  const [catalogSource, setCatalogSource] = useState("");
  const [statusText, setStatusText] = useState("");
  const [auditResult, setAuditResult] = useState<ManifestAuditResponse | null>(null);
  const [profileFormat, setProfileFormat] = useState<"TOML" | "JSON">("TOML");
  const [selectedLeg, setSelectedLeg] = useState<TrifectaLeg | null>(null);


  const invalidate = useCallback(() => {
    revisionRef.current += 1;
    onRememberRaw("trifecta", undefined);
    setAuditResult(null);
    setSelectedLeg(null);
    setStatusText("");
  }, [onRememberRaw]);

  const auditCatalog = useCallback(
    async (textOverride?: string) => {
      invalidate();
      const ticket = revisionRef.current;
      setStatusText("Inspecting catalog…");
      try {
        const rawText = textOverride ?? catalogText;
        const json = JSON.parse(rawText) as {
          jsonrpc?: string;
          result?: unknown;
        };
        const body =
          json?.jsonrpc === "2.0" && json.result ? json.result : json;
        const report = await apiFetch<ManifestAuditResponse>("/audit/manifest", {
          method: "POST",
          body,
        });
        if (revisionRef.current !== ticket) return;
        onRememberRaw("trifecta", report);
        setAuditResult(report);
        setSelectedLeg(null);
        setProfileFormat("TOML");
        setStatusText("Audit complete");
      } catch (error) {
        if (ticket === revisionRef.current) {
          setStatusText(error instanceof Error ? error.message : String(error));
        }
      }
    },
    [catalogText, invalidate, onRememberRaw],
  );

  const loadSample = useCallback(() => {
    const sampleJson = JSON.stringify(SAMPLE_CATALOG, null, 2);
    setCatalogSource(
      "Sample catalog — paste your own tools/list JSON to audit",
    );
    setCatalogText(sampleJson);
    void auditCatalog(sampleJson);
  }, [auditCatalog]);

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
        }
        right={
          <div id="manifest-result" className="stack">
            {auditResult && (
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
                      <button type="button" onClick={() => onOpenDrawer(auditResult)}>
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
              </>
            )}
          </div>
        }
      />
    </section>
  );
}
