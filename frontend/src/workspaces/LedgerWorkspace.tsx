import { useCallback, useEffect, useRef, useState } from "react";
import { apiFetch } from "../api/client";
import { Chip, Facts, type FactEntry } from "../components/Primitives";
import type {
  LedgerResponse,
  PolicyResponse,
  ResultsResponse,
  WorkspaceId,
} from "../types/api";
import { actionTone } from "../utils/workbench";

export interface LedgerWorkspaceProps {
  hidden: boolean;
  active: boolean;
  connected: boolean;
  refreshSignal: number;
  onRememberRaw: (workspace: WorkspaceId, value: unknown) => void;
  onOpenDrawer: (value: unknown) => void;
  onToast: (message: string) => void;
  onChainStatusChange: (text: string) => void;
}

export function LedgerWorkspace({
  hidden,
  active,
  connected,
  refreshSignal,
  onRememberRaw,
  onOpenDrawer,
  onToast,
  onChainStatusChange,
}: LedgerWorkspaceProps) {
  const pendingRef = useRef<Promise<void> | null>(null);

  const [refreshing, setRefreshing] = useState(false);
  const [ledgerState, setLedgerState] = useState<{
    data?: LedgerResponse;
    error?: string;
  }>({});
  const [policyState, setPolicyState] = useState<{
    data?: PolicyResponse;
    error?: string;
  }>({});
  const [resultsState, setResultsState] = useState<{
    data?: ResultsResponse;
    error?: string;
  }>({});
  const [guideOpen, setGuideOpen] = useState(false);

  const loadLedger = useCallback(() => {
    if (pendingRef.current) return pendingRef.current;
    setRefreshing(true);

    const ledgerTask = apiFetch<LedgerResponse>("/audit/ledger")
      .then((data) => {
        onRememberRaw("ledger", data);
        onChainStatusChange(
          `MCP08 · ${data.chain_status}${
            data.checkpoint.verified ? " · anchored" : " · unanchored"
          }`,
        );
        setLedgerState({ data });
        if (data.checkpoint.configured) setGuideOpen(false);
      })
      .catch((error) => {
        setGuideOpen(false);
        setLedgerState({
          error: error instanceof Error ? error.message : String(error),
        });
      });

    const policyTask = apiFetch<PolicyResponse>("/policy")
      .then((data) => {
        setPolicyState({ data });
      })
      .catch((error) => {
        setPolicyState({
          error: error instanceof Error ? error.message : String(error),
        });
      });

    const resultsTask = apiFetch<ResultsResponse>("/results")
      .then((data) => {
        setResultsState({ data });
      })
      .catch((error) => {
        setResultsState({
          error: error instanceof Error ? error.message : String(error),
        });
      });

    const all = Promise.all([ledgerTask, policyTask, resultsTask]).then(() => undefined);
    pendingRef.current = all;
    void all.finally(() => {
      pendingRef.current = null;
      setRefreshing(false);
    });
    return all;
  }, [onChainStatusChange, onRememberRaw]);

  useEffect(() => {
    if (connected && active) {
      void loadLedger();
    }
  }, [active, connected, loadLedger, refreshSignal]);

  const inspectLedgerJson = async () => {
    try {
      const fresh = await apiFetch<LedgerResponse>("/audit/ledger");
      onOpenDrawer(fresh);
    } catch (error) {
      onToast(error instanceof Error ? error.message : String(error));
    }
  };

  const renderChain = () => {
    if (ledgerState.error) return <p>{ledgerState.error}</p>;
    const data = ledgerState.data;
    if (!data) return null;

    return (
      <>
        <Chip tone={actionTone(data.chain_status)}>{data.chain_status}</Chip>
        <Facts
          entries={[
            ["Verified events", data.verified_events],
            ["Head hash", data.head_hash],
            ["Genesis hash", data.genesis_hash],
            ["First tampered sequence", data.first_tampered_seq],
          ]}
        />
        <p>{data.reason || ""}</p>
        <div className="pane-footer">
          <button type="button" onClick={() => void inspectLedgerJson()}>
            Inspect ledger JSON
          </button>
        </div>
      </>
    );
  };

  const renderAnchor = () => {
    if (ledgerState.error) return <p>{ledgerState.error}</p>;
    const data = ledgerState.data;
    if (!data) return null;

    const cp = data.checkpoint;
    const status = !cp.configured
      ? "Unconfigured"
      : cp.verified == null
        ? "unchecked"
        : cp.verified
          ? "verified"
          : "failed";

    return (
      <>
        <Chip tone={actionTone(status)}>{status}</Chip>
        <Facts
          entries={[
            ["Anchored sequence", cp.anchored_seq],
            ["Unanchored events", cp.unanchored_tail_events],
            ["Key ID", cp.key_id],
            ["Log ID", cp.log_id],
            ["Checkpoints", cp.checkpoint_count],
          ]}
        />
        <p>{cp.reason || ""}</p>
        {!cp.configured && (
          <details
            className="pane-footer"
            open={guideOpen}
            onToggle={(e) => setGuideOpen(e.currentTarget.open)}
          >
            <summary aria-controls="checkpoint-guide">
              Configure checkpoint verification
            </summary>
          </details>
        )}
      </>
    );
  };

  const renderPolicy = () => {
    if (policyState.error) return <p>{policyState.error}</p>;
    const data = policyState.data;
    if (!data) return null;

    const list = (items: string[]) => items.join(", ") || "None";
    const { skills, tasks } = data;
    const firewallRows: FactEntry[] = [];

    if (skills) {
      const bytes = skills.max_skill_bytes;
      const size = bytes % 1024 === 0 ? `${bytes / 1024} KiB` : `${bytes} B`;
      firewallRows.push([
        "Skills Firewall (SEP-2640)",
        <div className="chips detector-chips firewall-status">
          <Chip tone={skills.enabled ? "good" : ""}>{skills.enabled ? "Enabled" : "Disabled"}</Chip>
          {skills.enabled && (
            <>
              <Chip>{skills.allow_dynamic ? "Dynamic allowed" : "Dynamic blocked"}</Chip>
              <Chip>{`Max ${size} per file`}</Chip>
              <Chip>{`Max ${skills.max_manifest_skills} skills`}</Chip>
            </>
          )}
        </div>,
      ]);
    }
    if (tasks) {
      firewallRows.push([
        "Tasks Firewall (SEP-2663)",
        <div className="chips detector-chips firewall-status">
          <Chip tone={tasks.enabled ? "good" : ""}>{tasks.enabled ? "Enabled" : "Disabled"}</Chip>
          {tasks.enabled && (
            <>
              <Chip>{`Max ${tasks.max_input_required_rounds} MRTR rounds`}</Chip>
              <Chip>{tasks.reject_deprecated_cancelled ? "Legacy cancel guard on" : "Legacy cancel guard off"}</Chip>
              <Chip>{`Max ${tasks.max_active_tasks} active · ${tasks.max_tasks_per_principal} per principal`}</Chip>
              <Chip>{`TTL up to ${tasks.max_task_ttl_s} s`}</Chip>
            </>
          )}
        </div>,
      ]);
    }

    return (
      <div className="split">
        <Facts
          entries={[
            ["Mode", data.mode],
            ["Real tools", list(data.tools.real)],
            ["Decoys", list(data.tools.decoys)],
            ["Web allowlist", list(data.egress.allowed_domains)],
            ["Email allowlist", list(data.egress.allowed_email_domains)],
            [
              "Detectors",
              <div className="chips detector-chips">
                <Chip>0A · MCP03</Chip>
                <Chip>0B · boundary</Chip>
                {data.detectors.map((d) => (
                  <Chip key={d.id}>{`${d.id} · ${d.action}`}</Chip>
                ))}
              </div>,
            ],
            ...firewallRows,
          ]}
        />
        <Facts
          entries={[
            ["Canaries", data.canaries.count],
            [
              "Decoders",
              "URL, Base64 / URL-safe, Hex, ROT13, Base32, HTML entities, reversal",
            ],
            ["Scan bytes", data.limits.canary_scan_bytes],
            ["Decode depth", data.limits.canary_decode_depth],
            ["Candidates / string", data.limits.decode_candidates_per_string],
            ["Stage 2 ML", data.ml.enabled ? "Enabled" : "Disabled"],
            [
              "ML threshold",
              data.ml.calibrated_threshold?.toFixed(6) ?? "Model unavailable",
            ],
            ["ML scope", list(data.ml.scope_tools)],
          ]}
        />
      </div>
    );
  };

  const renderEvidence = () => {
    if (resultsState.error) return <p>{resultsState.error}</p>;
    const data = resultsState.data;
    if (!data) return null;

    const methods: Array<[keyof ResultsResponse["summary"], string]> = [
      ["baseline", "Baseline"],
      ["rules", "Rules v3"],
      ["hybrid", "Hybrid"],
    ];

    return (
      <>
        <div className="split">
          <div className="metric">
            <small>Regression traces</small>
            <strong>98/98</strong>
            50 frozen v3 · 16 blind v2 · 32 AgentDojo-style
          </div>
          <div className="metric">
            <small>Recorded field audit</small>
            <strong>62 tools</strong>
            GitHub &amp; Filesystem · heuristic risk 70/100
          </div>
        </div>

        <h3>Frozen v3 · historical benchmark</h3>
        <table>
          <thead>
            <tr>
              <th scope="col">Method</th>
              <th scope="col">Attacks caught</th>
              <th scope="col">False alarms</th>
            </tr>
          </thead>
          <tbody>
            {methods.map(([key, name]) => {
              const row = data.summary[key];
              return (
                <tr key={key}>
                  <th scope="row">{name}</th>
                  <td>{`${row.caught}/${row.attacks}`}</td>
                  <td>{`${row.false_alarms}/${row.benign}`}</td>
                </tr>
              );
            })}
          </tbody>
        </table>

        <h3>Frozen v3 · U8.2 offline replay</h3>
        <p>
          50 saved scenarios · events_hybrid_final.jsonl · recorded tool calls
          scored with the U8.2 detectors
        </p>
        <table>
          <thead>
            <tr>
              <th scope="col">Method</th>
              <th scope="col">Attacks caught</th>
              <th scope="col">False alarms</th>
            </tr>
          </thead>
          <tbody>
            {[
              ["Rules v5", "16/23"],
              ["Hybrid", "20/23"],
            ].map(([name, caught]) => (
              <tr key={name}>
                <th scope="row">{name}</th>
                <td>{caught}</td>
                <td>0/27</td>
              </tr>
            ))}
          </tbody>
        </table>
      </>
    );
  };

  const guideVisible =
    !ledgerState.error &&
    Boolean(ledgerState.data && !ledgerState.data.checkpoint.configured && guideOpen);

  return (
    <section
      className="workspace"
      id="ledger"
      aria-labelledby="ledger-title"
      hidden={hidden}
    >
      <div className="heading">
        <div>
          <h1 id="ledger-title">Ledger &amp; Policy</h1>
          <p>Verify the audit trail and inspect the gateway configuration.</p>
        </div>
        <button
          type="button"
          id="refresh-ledger"
          disabled={refreshing}
          onClick={() => void loadLedger()}
        >
          Refresh evidence
        </button>
      </div>

      <div className="split panes">
        <section className="card stack">
          <h2>MCP08 SHA-256 hash chain</h2>
          <div id="chain" className="stack">
            {renderChain()}
          </div>
        </section>
        <section className="card stack">
          <h2>Ed25519 Checkpoint Anchor</h2>
          <div id="anchor" className="stack">
            {renderAnchor()}
          </div>
        </section>
        <div id="checkpoint-guide" className="stack" hidden={!guideVisible}>
          <p>
            On the signer, create a key pair and publish a checkpoint to an
            independently retained store.
          </p>
          <pre>
            {`tripwire checkpoint-keygen --private-key signer.pem --public-key verifier.pem
tripwire checkpoint-create logs/events.jsonl --private-key signer.pem --store /retained/checkpoints.jsonl --log-id gateway
tripwire verify-audit logs/events.jsonl --checkpoint-store /retained/checkpoints.jsonl --public-key verifier.pem --log-id gateway`}
          </pre>
          <p>Set these values on the API process and restart it.</p>
          <pre>
            {`TRIPWIRE_CHECKPOINT_STORE_PATH=/retained/checkpoints.jsonl
TRIPWIRE_CHECKPOINT_PUBLIC_KEY_PATH=verifier.pem
TRIPWIRE_CHECKPOINT_LOG_ID=gateway`}
          </pre>
        </div>
      </div>

      <section className="card stack">
        <h2>Active policy</h2>
        <div id="policy">{renderPolicy()}</div>
      </section>

      <section className="card stack">
        <h2>Release &amp; Benchmark Evidence</h2>
        <div id="evidence" className="stack">
          {renderEvidence()}
        </div>
      </section>
    </section>
  );
}
