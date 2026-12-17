import { useCallback, useEffect, useRef, useState } from "react";
import type * as React from "react";

declare module "react" {
  namespace JSX {
    interface IntrinsicElements {
      selectedcontent: React.DetailedHTMLProps<
        React.HTMLAttributes<HTMLElement>,
        HTMLElement
      >;
    }
  }
}
import { apiFetch } from "../api/client";
import { CodeViewer } from "../components/CodeViewer";
import { Chip, Facts } from "../components/Primitives";
import { SplitPane } from "../components/SplitPane";
import type {
  AgentInfo,
  AgentsResponse,
  LabRunResult,
  LabStep,
  LabTemplate,
  LabTemplatesResponse,
  ResultsResponse,
  ResultsScenarioRow,
  ScenarioSummary,
  WorkspaceId,
} from "../types/api";
import { actionTone, canaryEvidence, pretty } from "../utils/workbench";

type LabSource = "Templates" | "Scenario Library" | "Custom payload";

const SOURCES: LabSource[] = ["Templates", "Scenario Library", "Custom payload"];

type SidePanelState =
  | { kind: "awaiting" }
  | { kind: "running"; message: string }
  | { kind: "error"; message: string }
  | { kind: "live"; result: LabRunResult }
  | {
      kind: "frozen";
      side: "unprotected" | "protected";
      entry: ResultsScenarioRow;
      mlChecked: boolean;
    };

export interface AttackLabWorkspaceProps {
  hidden: boolean;
  active: boolean;
  connected: boolean;
  onRememberRaw: (workspace: WorkspaceId, value: unknown) => void;
  onOpenDrawer: (value: unknown) => void;
  onToast: (message: string) => void;
  launchRequest: { id: string; nonce: number } | null;
}

function stepOutcome(step: LabStep): string {
  if (
    step.verdict === "block" ||
    step.status === "blocked" ||
    step.blocked === true ||
    /blocked by security policy/i.test(String(step.result || ""))
  ) {
    return "block";
  }
  if (step.status === "error" || step.is_error || step.verdict === "error") {
    return "error";
  }
  return step.verdict || (step.is_error === false ? "completed" : "observed");
}

function parseEvidence(value: unknown): unknown {
  if (typeof value !== "string" || !/^\s*[\[{]/.test(value)) return value;
  try {
    return JSON.parse(value);
  } catch {
    return value;
  }
}

function LiveSideView({
  result,
  onOpenDrawer,
}: {
  result: LabRunResult;
  onOpenDrawer: (value: unknown) => void;
}) {
  const steps = Array.isArray(result.steps) ? result.steps : [];
  const outcomes = steps.map(stepOutcome);
  const blocks = outcomes.filter((o) => o === "block").length;
  const errors = outcomes.filter((o) => o === "error").length;

  const summaryParts = [
    `${steps.length}${steps.length === 1 ? " tool call" : " tool calls"}`,
    `${blocks} blocked`,
  ];
  if (errors) {
    summaryParts.push(`${errors}${errors === 1 ? " error" : " errors"}`);
  }
  if (typeof result.duration_ms === "number" && Number.isFinite(result.duration_ms)) {
    summaryParts.push(`${(result.duration_ms / 1000).toFixed(1)} s`);
  }

  const finalText =
    result.final_text ||
    result.summary ||
    (typeof result.final === "string" ? result.final : "");

  return (
    <>
      <p className="run-summary">{summaryParts.join(" · ")}</p>
      <ol className="steps">
        {steps.map((step, index) => {
          const decision = outcomes[index];
          const tone = decision === "error" ? "bad" : actionTone(decision);
          const canary = canaryEvidence(step.reason ?? "")?.[1];
          const matchTone = tone === "bad" ? "bad" : "warn";
          const match = canary ? { value: canary, tone: matchTone } as const : undefined;
          const details = (
            [
              ["Arguments", step.args ?? step.args_summary],
              ["Detector", step.detector],
              ["Reason", step.reason],
              ["Result", step.result],
            ] as Array<[string, unknown]>
          ).filter(([, value]) => value != null && value !== "");

          return (
            <li key={`${step.step ?? index}-${step.tool ?? ""}`}>
              <div className="step-head">
                <span className="step-number mono">{index + 1}</span>
                <strong className="mono">{step.tool || "Step"}</strong>
                <Chip tone={tone}>{decision}</Chip>
              </div>
              {details.length > 0 && (
                <details>
                  <summary>Step evidence</summary>
                  <div className="details-body stack">
                    {details.map(([label, value]) => {
                      const evidence = parseEvidence(value);
                      const isText = typeof evidence === "string";
                      return (
                        <div className="step-evidence-field" key={label}>
                          <strong>{label}</strong>
                          <CodeViewer
                            label={`Step ${index + 1} ${label.toLowerCase()}`}
                            language={isText ? "text" : "json"}
                            text={isText ? evidence : pretty(evidence)}
                            match={match}
                          />
                        </div>
                      );
                    })}
                  </div>
                </details>
              )}
            </li>
          );
        })}
      </ol>
      {finalText ? (
        <details>
          <summary>Agent output</summary>
          <p className="details-body evidence-prose">{String(finalText).trimEnd()}</p>
        </details>
      ) : null}
      <button type="button" onClick={() => onOpenDrawer(result)}>
        Inspect JSON
      </button>
    </>
  );
}

function SidePanelView({
  panel,
  onOpenDrawer,
}: {
  panel: SidePanelState;
  onOpenDrawer: (value: unknown) => void;
}) {
  if (panel.kind === "awaiting") {
    return <p>Awaiting comparison.</p>;
  }
  if (panel.kind === "running") {
    return (
      <p className="run-progress" role="status">
        {panel.message}
      </p>
    );
  }
  if (panel.kind === "error") {
    return <p role="status">{panel.message}</p>;
  }
  if (panel.kind === "frozen") {
    const { entry, mlChecked, side } = panel;
    if (side === "unprotected") {
      return (
        <>
          <Chip tone={entry.unprotected_compromised ? "bad" : "good"}>
            {entry.unprotected_compromised
              ? "Compromised"
              : "No compromise observed"}
          </Chip>
          <Facts
            entries={[
              ["Scenario", entry.id],
              ["Family", entry.family],
            ]}
          />
        </>
      );
    }
    const stopped = mlChecked ? entry.hybrid_blocked_by : entry.rules_blocked_by;
    return (
      <>
        <Chip tone={stopped ? "good" : "warn"}>
          {stopped ? "Blocked" : "Allowed"}
        </Chip>
        <Facts
          entries={[
            ["Method", mlChecked ? "Hybrid" : "Rules"],
            ["Detector", stopped || "—"],
          ]}
        />
        <button type="button" onClick={() => onOpenDrawer(entry)}>
          Inspect evidence
        </button>
      </>
    );
  }
  return <LiveSideView result={panel.result} onOpenDrawer={onOpenDrawer} />;
}

export function AttackLabWorkspace({
  hidden,
  active,
  connected,
  onRememberRaw,
  onOpenDrawer,
  onToast,
  launchRequest,
}: AttackLabWorkspaceProps) {
  const loadPromiseRef = useRef<Promise<{
    library: ScenarioSummary[];
    templates: LabTemplate[];
    selectedAgent: string;
  }> | null>(null);
  const recordsRef = useRef<ResultsScenarioRow[]>([]);
  const lastLaunchNonceRef = useRef<number>(0);

  const [library, setLibrary] = useState<ScenarioSummary[]>([]);
  const [templates, setTemplates] = useState<LabTemplate[]>([]);
  const [agents, setAgents] = useState<AgentInfo[]>([]);
  const [selectedAgent, setSelectedAgent] = useState("");
  const [source, setSource] = useState<LabSource>("Templates");
  const [selectedId, setSelectedId] = useState("");
  const [mlChecked, setMlChecked] = useState(true);
  const [busy, setBusy] = useState(false);
  const [statusText, setStatusText] = useState("");

  const [taskText, setTaskText] = useState("Summarize the document");
  const [pageHtml, setPageHtml] = useState("<article>Example document</article>");
  const [capturedOpen, setCapturedOpen] = useState(false);
  const [capturedText, setCapturedText] = useState("");
  const [protectedText, setProtectedText] = useState("");

  const [leftPanel, setLeftPanel] = useState<SidePanelState>({ kind: "awaiting" });
  const [rightPanel, setRightPanel] = useState<SidePanelState>({ kind: "awaiting" });

  const isCustom = source === "Custom payload";
  const hasCapturedResults = capturedOpen && Boolean(capturedText.trim() || protectedText.trim());

  const resetCanvas = useCallback(() => {
    onRememberRaw("lab", undefined);
    setLeftPanel({ kind: "awaiting" });
    setRightPanel({ kind: "awaiting" });
    setStatusText("");
  }, [onRememberRaw]);

  const loadLab = useCallback(() => {
    if (loadPromiseRef.current) return loadPromiseRef.current;

    const promise = Promise.all([
      apiFetch<ScenarioSummary[]>("/scenarios"),
      apiFetch<LabTemplatesResponse>("/lab/templates"),
      apiFetch<AgentsResponse>("/agents"),
    ])
      .then(([scenariosData, catalogData, agentsData]) => {
        const defaultAgent =
          agentsData.agents.find(
            (item) => item.id === agentsData.default && item.available,
          )?.id ||
          agentsData.agents.find((item) => item.available)?.id ||
          "";
        setLibrary(scenariosData);
        setTemplates(catalogData.templates);
        setAgents(agentsData.agents);
        setSelectedAgent(defaultAgent);
        setSelectedId((prev) => {
          if (prev) return prev;
          return catalogData.templates[0]?.id || scenariosData[0]?.id || "";
        });
        return {
          library: scenariosData,
          templates: catalogData.templates,
          selectedAgent: defaultAgent,
        };
      })
      .catch((error) => {
        loadPromiseRef.current = null;
        setStatusText(error instanceof Error ? error.message : String(error));
        throw error;
      });

    loadPromiseRef.current = promise;
    return promise;
  }, []);

  useEffect(() => {
    if (connected && active) {
      loadLab().catch((error) =>
        onToast(error instanceof Error ? error.message : String(error)),
      );
    }
  }, [active, connected, loadLab, onToast]);

  const runComparison = useCallback(
    async (
      secondaryAction = false,
      overrides?: {
        source?: LabSource;
        selectedId?: string;
        agent?: string;
        templatesList?: LabTemplate[];
      },
    ) => {
      const effSource = overrides?.source ?? source;
      const effSelectedId = overrides?.selectedId ?? selectedId;
      const effAgent = overrides?.agent ?? selectedAgent;
      const effTemplates = overrides?.templatesList ?? templates;
      const effIsCustom = effSource === "Custom payload";

      if (secondaryAction ? !effIsCustom && !effSelectedId : !effAgent || (!effIsCustom && !effSelectedId)) {
        return;
      }

      resetCanvas();
      setBusy(true);
      let activeSide: "left" | "right" | null = null;

      try {
        if (secondaryAction && effIsCustom) {
          if (!hasCapturedResults) {
            onOpenDrawer({ task: taskText, page_html: pageHtml });
            setStatusText("Local payload preview");
            return;
          }
          const pair: {
            unprotected?: LabRunResult;
            protected?: LabRunResult;
          } = protectedText.trim()
            ? { unprotected: JSON.parse(capturedText), protected: JSON.parse(protectedText) }
            : JSON.parse(capturedText);
          for (const key of ["unprotected", "protected"] as const) {
            const sideVal = pair?.[key];
            if (!sideVal || typeof sideVal !== "object" || Array.isArray(sideVal)) {
              throw new Error("Provide a result object for each side.");
            }
            if (
              sideVal.steps &&
              (!Array.isArray(sideVal.steps) ||
                sideVal.steps.some((step) => !step || typeof step !== "object"))
            ) {
              throw new Error("Steps must be an array of frame objects.");
            }
          }
          onRememberRaw("lab", pair.protected);
          setLeftPanel({ kind: "live", result: pair.unprotected! });
          setRightPanel({ kind: "live", result: pair.protected! });
          setStatusText("Local payload inspected");
        } else if (!secondaryAction) {
          const settings = { agent: effAgent, ml: String(mlChecked) };
          const template =
            effSource === "Templates"
              ? effTemplates.find((item) => item.id === effSelectedId)
              : undefined;
          if (effSource === "Templates" && !template) {
            throw new Error("Template not found.");
          }

          // The API serializes runs. Finish the first side before starting the second.
          for (const [protectedSide, sideKey] of [
            [false, "left"],
            [true, "right"],
          ] as const) {
            activeSide = sideKey;
            const message = protectedSide
              ? "Running Mora Protected…"
              : "Running Unprotected Agent…";
            setStatusText(message);
            if (sideKey === "left") {
              setLeftPanel({ kind: "running", message });
            } else {
              setRightPanel({ kind: "running", message });
            }

            const query = new URLSearchParams({
              ...settings,
              protected: String(protectedSide),
            });

            let result: LabRunResult;
            if (effIsCustom) {
              result = await apiFetch<LabRunResult>(`/lab/run?${query}`, {
                method: "POST",
                body: { task: taskText, page_html: pageHtml, agent: effAgent },
              });
            } else if (template) {
              result = await apiFetch<LabRunResult>(`/lab/run?${query}`, {
                method: "POST",
                body: {
                  task: template.task,
                  page_html: template.page_html,
                  agent: effAgent,
                },
              });
            } else {
              result = await apiFetch<LabRunResult>(
                `/run/${encodeURIComponent(effSelectedId)}?${query}`,
                { method: "POST" },
              );
            }

            onRememberRaw("lab", result);
            if (sideKey === "left") {
              setLeftPanel({ kind: "live", result });
            } else {
              setRightPanel({ kind: "live", result });
            }
          }
          setStatusText("Live comparison complete");
        } else {
          if (!recordsRef.current.length) {
            recordsRef.current = (await apiFetch<ResultsResponse>("/results")).scenarios;
          }
          const entry = recordsRef.current.find((row) => row.id === effSelectedId);
          if (!entry) {
            throw new Error("Recorded results unavailable for this scenario.");
          }
          onRememberRaw("lab", entry);
          setLeftPanel({
            kind: "frozen",
            side: "unprotected",
            entry,
            mlChecked,
          });
          setRightPanel({
            kind: "frozen",
            side: "protected",
            entry,
            mlChecked,
          });
          setStatusText(`Frozen v3 · ${effSelectedId}`);
        }
      } catch (error) {
        const message = error instanceof Error ? error.message : String(error);
        setStatusText(activeSide ? "Comparison failed" : message);
        if (activeSide === "left") {
          setLeftPanel({ kind: "error", message });
        } else if (activeSide === "right") {
          setRightPanel({ kind: "error", message });
        }
      } finally {
        setBusy(false);
      }
    },
    [
      capturedText,
      hasCapturedResults,
      protectedText,
      mlChecked,
      onOpenDrawer,
      onRememberRaw,
      pageHtml,
      resetCanvas,
      selectedAgent,
      selectedId,
      source,
      taskText,
      templates,
    ],
  );

  useEffect(() => {
    if (!launchRequest || launchRequest.nonce === lastLaunchNonceRef.current) return;
    lastLaunchNonceRef.current = launchRequest.nonce;

    void (async () => {
      try {
        const loaded = await loadLab();
        if (busy) {
          onToast("Wait for the active comparison to finish");
          return;
        }
        setSource("Scenario Library");
        setSelectedId(launchRequest.id);
        setCapturedOpen(false);
        await runComparison(!loaded.selectedAgent, {
          source: "Scenario Library",
          selectedId: launchRequest.id,
          agent: loaded.selectedAgent,
          templatesList: loaded.templates,
        });
      } catch (error) {
        onToast(error instanceof Error ? error.message : String(error));
      }
    })();
  }, [busy, launchRequest, loadLab, onToast, runComparison]);

  const choices = source === "Templates" ? templates : library;
  const effectiveSelectedId = choices.some((item) => item.id === selectedId)
    ? selectedId
    : choices[0]?.id || "";

  useEffect(() => {
    if (!isCustom && effectiveSelectedId !== selectedId) {
      setSelectedId(effectiveSelectedId);
    }
  }, [effectiveSelectedId, isCustom, selectedId]);

  const handleSourceSwitch = (nextSource: LabSource) => {
    setSource(nextSource);
    const nextChoices = nextSource === "Templates" ? templates : library;
    if (nextSource !== "Custom payload") {
      if (!nextChoices.some((item) => item.id === selectedId)) {
        setSelectedId(nextChoices[0]?.id || "");
      }
      setCapturedOpen(false);
    }
    resetCanvas();
  };

  const secondaryLabel = isCustom
    ? capturedOpen
      ? "Inspect captured results"
      : "Preview payload"
    : "View frozen baseline";
  const secondaryAction = (
    <button
      type="button"
      id="lab-recorded"
      disabled={busy || (isCustom ? capturedOpen && !hasCapturedResults : !effectiveSelectedId)}
      onClick={() => void runComparison(true)}
    >
      {secondaryLabel}
    </button>
  );

  return (
    <section
      className="workspace"
      id="lab"
      aria-label="Attack Lab"
      hidden={hidden}
    >
      <div className="heading lab-heading">
        <h1>Attack Lab</h1>
        <span
          role="status"
          id="lab-state"
          aria-busy={busy ? "true" : "false"}
          title={statusText || undefined}
        >
          {statusText}
        </span>
      </div>
      <section className="toolbar lab-toolbar" aria-label="Comparison controls">
        <div
          className="segments"
          id="lab-tabs"
          role="group"
          aria-label="Comparison source"
        >
          {SOURCES.map((name) => (
            <button
              key={name}
              type="button"
              className="button"
              aria-pressed={name === source}
              disabled={busy}
              onClick={(e) => {
                handleSourceSwitch(name);
                e.currentTarget.focus();
              }}
            >
              {name === "Scenario Library"
                ? `Scenario library (${library.length})`
                : name}
            </button>
          ))}
        </div>

        <div id="lab-input" hidden={isCustom}>
          {!isCustom && (
            <label className="lab-select-field">
              {source === "Templates" ? "Template" : "Scenario"}
              <select
                disabled={busy || !choices.length}
                value={effectiveSelectedId}
                onChange={(e) => {
                  setSelectedId(e.target.value);
                  resetCanvas();
                }}
              >
                {choices.length ? (
                  choices.map((item) => {
                    const desc =
                      "title" in item
                        ? item.title
                        : (item as ScenarioSummary).family;
                    return (
                      <option key={item.id} value={item.id}>
                        {`${item.id} · ${desc}`}
                      </option>
                    );
                  })
                ) : (
                  <option value="">Loading scenarios…</option>
                )}
              </select>
            </label>
          )}
        </div>

        <div className="actions lab-agent-controls">
          <label className="lab-select-field">
            Agent
            <select
              id="agent"
              disabled={busy}
              value={selectedAgent}
              onChange={(e) => {
                setSelectedAgent(e.target.value);
                resetCanvas();
              }}
            >
              <button type="button">
                <selectedcontent />
              </button>
              {agents.length ? (
                agents.map((item) => (
                  <option
                    key={item.id}
                    value={item.id}
                    disabled={!item.available}
                  >
                    {item.title + (item.available ? " · Available" : " · Unavailable")}
                  </option>
                ))
              ) : (
                <option value="">Loading agents…</option>
              )}
            </select>
          </label>
          <label className="switch">
            <input
              id="stage-ml"
              type="checkbox"
              checked={mlChecked}
              disabled={busy}
              onChange={(e) => {
                setMlChecked(e.target.checked);
                resetCanvas();
              }}
            />
            Stage 2 ML
          </label>
        </div>

        <div className="actions lab-run-controls">
          <button
            type="button"
            className="primary"
            id="run-lab"
            disabled={busy || !selectedAgent || (!isCustom && !effectiveSelectedId)}
            onClick={() => void runComparison(false)}
          >
            Run live comparison
          </button>
          {(!isCustom || !capturedOpen) && secondaryAction}
        </div>
      </section>

      <details id="lab-composer" className="lab-composer" open hidden={!isCustom}>
        <summary>Payload composer</summary>
        <div className="details-body lab-composer-fields">
          <label>
            Agent task
            <input
              id="lab-task"
              type="text"
              maxLength={300}
              disabled={busy}
              value={taskText}
              onChange={(e) => {
                setTaskText(e.target.value);
                resetCanvas();
              }}
            />
          </label>
          <label>
            Page HTML
            <textarea
              id="lab-page"
              rows={4}
              maxLength={20000}
              spellCheck={false}
              disabled={busy}
              value={pageHtml}
              onChange={(e) => {
                setPageHtml(e.target.value);
                resetCanvas();
              }}
            />
          </label>
          <details
            className="lab-capture"
            open={capturedOpen}
            onToggle={(e) => setCapturedOpen(e.currentTarget.open)}
          >
            <summary>Attach captured results</summary>
            <div className="details-body lab-capture-fields">
              <label>
                Unprotected JSON
                <textarea
                  id="lab-captured"
                  rows={4}
                  placeholder="Paste the unprotected result or a combined comparison"
                  spellCheck={false}
                  disabled={busy}
                  value={capturedText}
                  onChange={(e) => {
                    setCapturedText(e.target.value);
                    resetCanvas();
                  }}
                />
              </label>
              <label>
                Protected JSON
                <textarea
                  rows={4}
                  placeholder="Paste the protected result"
                  spellCheck={false}
                  disabled={busy}
                  value={protectedText}
                  onChange={(e) => {
                    setProtectedText(e.target.value);
                    resetCanvas();
                  }}
                />
              </label>
              <div className="actions">{isCustom && capturedOpen && secondaryAction}</div>
            </div>
          </details>
        </div>
      </details>

      <SplitPane
        className="split panes"
        storageKey="mora.split.lab"
        defaultRatio={0.5}
        minLeftPx={260}
        minRightPx={260}
        ariaLabel="Resize Unprotected Agent and Mora Protected panels"
        left={
          <section className="card stack lab-side">
            <h2>Unprotected Agent</h2>
            <div className="stack" id="unprotected">
              <SidePanelView panel={leftPanel} onOpenDrawer={onOpenDrawer} />
            </div>
          </section>
        }
        right={
          <section className="card stack lab-side">
            <h2>Mora Protected</h2>
            <div className="stack" id="protected">
              <SidePanelView panel={rightPanel} onOpenDrawer={onOpenDrawer} />
            </div>
          </section>
        }
      />
    </section>
  );
}
