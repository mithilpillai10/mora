import { useCallback, useEffect, useRef, useState } from "react";
import { apiFetch } from "../api/client";
import { Chip } from "../components/Primitives";
import type { ManifestAuditResponse, WorkspaceId } from "../types/api";
import { useSegmentedIndicator } from "../utils/workbench";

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
  const formatSegmentsRef = useRef<HTMLDivElement>(null);

  const [catalogText, setCatalogText] = useState("");
  const [catalogSource, setCatalogSource] = useState("");
  const [statusText, setStatusText] = useState("");
  const [auditResult, setAuditResult] = useState<ManifestAuditResponse | null>(null);
  const [profileFormat, setProfileFormat] = useState<"TOML" | "JSON">("TOML");

  useSegmentedIndicator(formatSegmentsRef, `${profileFormat}:${Boolean(auditResult)}`);

  const invalidate = useCallback(() => {
    revisionRef.current += 1;
    onRememberRaw("trifecta", undefined);
    setAuditResult(null);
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

  const groups: Array<[string, string[]]> = auditResult
    ? [
        ["Untrusted Ingress", auditResult.ingress_tools],
        ["Sensitive Reads", auditResult.sensitive_read_tools],
        ["Outbound Sinks", auditResult.outbound_sink_tools],
      ]
    : [];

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
      onToast("Clipboard unavailable. Select and copy the TOML below.");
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

      <section className="card stack">
        <div className="card-head">
          <label htmlFor="catalog">
            <strong>tools/list JSON</strong>
          </label>
          <button type="button" id="sample" onClick={loadSample}>
            Load sample
          </button>
        </div>
        <small id="catalog-source">{catalogSource}</small>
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
        <div className="actions">
          <button
            type="button"
            className="primary"
            id="audit"
            onClick={() => void auditCatalog()}
          >
            Audit manifest
          </button>
          <span id="audit-state" role="status">
            {statusText}
          </span>
        </div>
      </section>

      <div id="manifest-result" className="stack">
        {auditResult && (
          <>
            <section className="card stack">
              <div className="card-head">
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
                <Chip tone={auditResult.trifecta_complete ? "warn" : "info"}>
                  {`Heuristic risk ${auditResult.risk_score}/100`}
                </Chip>
              </div>
              <div className="columns">
                {groups.map(([title, tools]) => (
                  <div key={title} className="role-group">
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
                ))}
              </div>
            </section>

            <section className="card stack">
              <h2>MCP03 metadata findings</h2>
              {findings.length ? (
                <table className="findings">
                  <thead>
                    <tr>
                      <th scope="col">Severity</th>
                      <th scope="col">Tool</th>
                      <th scope="col">Field path</th>
                      <th scope="col">Finding</th>
                    </tr>
                  </thead>
                  <tbody>
                    {findings.map((row) => (
                      <tr key={row.key}>
                        <td>
                          <Chip tone="warn">Warning</Chip>
                        </td>
                        <td className="mono">{row.tool}</td>
                        <td className="mono">{row.path}</td>
                        <td>{row.message}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              ) : (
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
                ref={formatSegmentsRef}
                className="segments"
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
              <pre>{profileText}</pre>
            </section>
          </>
        )}
      </div>
    </section>
  );
}
