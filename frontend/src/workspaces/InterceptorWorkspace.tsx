import { Fragment, useCallback, useEffect, useMemo, useRef, useState } from "react";
import { apiFetch } from "../api/client";
import { Chip, Facts } from "../components/Primitives";
import type { FactEntry } from "../components/Primitives";
import type {
  EventFrame,
  IncidentDetail,
  IncidentsResponse,
  ManifestAuditResponse,
  OverviewLiveResponse,
  TimelineItem,
  WorkspaceId,
} from "../types/api";
import {
  actionOf,
  actionTone,
  classifyFrameStage,
  downloadFile,
  pretty,
  reasonOf,
  useSegmentedIndicator,
} from "../utils/workbench";

type FrameFilter = "all" | "allow" | "alert" | "block";
type FrameSource = "live" | "recorded";

export interface StreamControls {
  receiveFrame: (frame: EventFrame) => void;
  syncFrames: () => void;
  moveFrame: (delta: number) => void;
  focusFilter: () => void;
}

export interface InterceptorWorkspaceProps {
  hidden: boolean;
  calibratedThreshold: number | null | undefined;
  onRememberRaw: (workspace: WorkspaceId, value: unknown) => void;
  onOpenDrawer: (value: unknown) => void;
  onToast: (message: string) => void;
  onSelectWorkspace: (id: WorkspaceId) => void;
  registerStreamControls: (controls: StreamControls) => void;
}

function byTime(a: EventFrame, b: EventFrame): number {
  return String(b.ts ?? "").localeCompare(String(a.ts ?? ""));
}

function timestampMicros(timestamp: string | undefined): number {
  const str = String(timestamp ?? "");
  const fractional = str.match(/\.(\d+)/)?.[1] || "";
  return Date.parse(str) * 1000 + Number(fractional.padEnd(6, "0").slice(3, 6));
}

function incidentIdOf(frame: EventFrame): string | undefined {
  if (frame.source && frame.id?.startsWith("INC-")) return frame.id;
  const action = actionOf(frame);
  if (frame.type === "verdict" && action && ["block", "alert"].includes(action)) {
    const prefix = (frame.verdict_id || frame.id)?.replaceAll("-", "").slice(0, 8);
    if (prefix && /^[a-f\d]{8}$/i.test(prefix)) return `INC-${prefix}`;
  }
  return undefined;
}

function pairLiveEvents(events: EventFrame[]): EventFrame[] {
  const pending = new Map<string, EventFrame[]>();
  const rows: EventFrame[] = [];
  const sorted = [...events].sort((a, b) => -byTime(a, b));
  for (const event of sorted) {
    const key = JSON.stringify([
      event.session_id,
      event.tool,
      event.call_id ?? event.call_sequence ?? null,
    ]);
    const queue = pending.get(key) || [];
    if (event.type === "tool_call") {
      const call: EventFrame = { ...event };
      queue.push(call);
      pending.set(key, queue);
      rows.push(call);
    } else {
      const call = queue.shift();
      if (call) {
        call.type = "verdict";
        call.verdict = event.verdict;
        call.verdict_id = event.id;
        call.latency = (timestampMicros(event.ts) - timestampMicros(call.ts)) / 1000;
      } else {
        rows.push(event);
      }
    }
  }
  return rows.reverse();
}

export function InterceptorWorkspace({
  hidden,
  calibratedThreshold,
  onRememberRaw,
  onOpenDrawer,
  onToast,
  onSelectWorkspace,
  registerStreamControls,
}: InterceptorWorkspaceProps) {
  const recentRef = useRef<Map<string, EventFrame>>(new Map());
  const listRef = useRef<HTMLDivElement>(null);
  const filterInputRef = useRef<HTMLInputElement>(null);
  const inspectorRef = useRef<HTMLElement>(null);
  const sourceSegmentsRef = useRef<HTMLDivElement>(null);

  const selectionVersionRef = useRef(0);
  const recordingVersionRef = useRef(0);
  const refreshTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null);
  const refreshingRef = useRef(false);
  const refreshAgainRef = useRef(false);
  const renderPendingRef = useRef(false);
  const roleCacheKeyRef = useRef("");

  const [liveRevision, setLiveRevision] = useState(0);
  const [recorded, setRecorded] = useState<EventFrame[]>([]);
  const [source, setSource] = useState<FrameSource>("live");
  const [filter, setFilter] = useState<FrameFilter>("all");
  const [searchQuery, setSearchQuery] = useState("");
  const [selectedId, setSelectedId] = useState<string | undefined>(undefined);
  const [selectedVerdictId, setSelectedVerdictId] = useState<string | undefined>(undefined);
  const [inspectedDetail, setInspectedDetail] = useState<EventFrame | IncidentDetail | null>(null);
  const [inspectedFrame, setInspectedFrame] = useState<EventFrame | null>(null);
  const [emptyHint, setEmptyHint] = useState(
    "Select a frame to inspect its session and evidence.",
  );
  const [overview, setOverview] = useState<OverviewLiveResponse | null>(null);
  const [ribbonAudit, setRibbonAudit] = useState<{
    status: "loading" | "empty" | "ready" | "error";
    data?: ManifestAuditResponse;
    message?: string;
  }>({ status: "empty" });

  useSegmentedIndicator(sourceSegmentsRef, source);

  const storeFrame = useCallback((frame: EventFrame) => {
    if (!frame.id || !frame.type || !["verdict", "tool_call"].includes(frame.type)) return;
    const recent = recentRef.current;
    recent.set(frame.id, frame);
    if (recent.size > 250) {
      const oldest = [...recent.values()].sort(byTime).pop();
      if (oldest) recent.delete(oldest.id);
    }
  }, []);

  const refreshMetrics = useCallback(async () => {
    if (refreshingRef.current) {
      refreshAgainRef.current = true;
      return;
    }
    refreshingRef.current = true;
    try {
      const data = await apiFetch<OverviewLiveResponse>("/overview/live");
      setOverview(data);
    } catch (error) {
      onToast(error instanceof Error ? error.message : String(error));
    } finally {
      refreshingRef.current = false;
      if (refreshAgainRef.current) {
        refreshAgainRef.current = false;
        void refreshMetrics();
      }
    }
  }, [onToast]);

  const receiveFrame = useCallback(
    (frame: EventFrame) => {
      storeFrame(frame);
      if (!renderPendingRef.current) {
        renderPendingRef.current = true;
        requestAnimationFrame(() => {
          renderPendingRef.current = false;
          setLiveRevision((n) => n + 1);
        });
      }
      if (!refreshTimerRef.current) {
        refreshTimerRef.current = setTimeout(() => {
          refreshTimerRef.current = null;
          void refreshMetrics();
        }, 900);
      }
    },
    [refreshMetrics, storeFrame],
  );

  const syncFrames = useCallback(async () => {
    try {
      const events = await apiFetch<EventFrame[]>("/events?limit=250");
      events.forEach(storeFrame);
      setLiveRevision((n) => n + 1);
    } catch (error) {
      onToast(error instanceof Error ? error.message : String(error));
    }
    void refreshMetrics();
  }, [onToast, refreshMetrics, storeFrame]);

  const pairedLive = useMemo(
    () => pairLiveEvents([...recentRef.current.values()]),
    // eslint-disable-next-line react-hooks/exhaustive-deps
    [liveRevision],
  );

  const allRows = source === "live" ? pairedLive : recorded;

  const visibleRows = useMemo(() => {
    const query = searchQuery.trim().toLowerCase();
    return allRows.filter((frame) => {
      const act = actionOf(frame);
      if (filter !== "all" && act !== filter) return false;
      const haystack = [
        frame.tool,
        frame.session_id,
        ...classifyFrameStage(frame),
        act,
      ]
        .join(" ")
        .toLowerCase();
      return haystack.includes(query);
    });
  }, [allRows, filter, searchQuery]);

  const maxLatency = useMemo(
    () => Math.max(1, ...allRows.map((frame) => frame.latency || 0)),
    [allRows],
  );

  const sessionCount = useMemo(
    () => new Set(allRows.map((f) => f.session_id)).size,
    [allRows],
  );

  const inspect = useCallback(
    async (frame: EventFrame, scroll = true) => {
      const version = ++selectionVersionRef.current;
      setSelectedId(frame.id);
      setSelectedVerdictId(frame.verdict_id);
      setInspectedFrame(frame);
      setInspectedDetail(frame);
      onRememberRaw("stream", frame);

      if (scroll && window.matchMedia("(max-width: 600px)").matches) {
        inspectorRef.current?.scrollIntoView({ block: "start" });
      }

      const id = incidentIdOf(frame);
      if (!id) return;
      try {
        const detail = await apiFetch<IncidentDetail>(
          `/incidents/${encodeURIComponent(id)}`,
        );
        if (version === selectionVersionRef.current) {
          setInspectedDetail(detail);
          onRememberRaw("stream", detail);
        }
      } catch (error) {
        if (version === selectionVersionRef.current) {
          onToast(error instanceof Error ? error.message : String(error));
        }
      }
    },
    [onRememberRaw, onToast],
  );

  useEffect(() => {
    if (!visibleRows.length) {
      ++selectionVersionRef.current;
      setSelectedId(undefined);
      setSelectedVerdictId(undefined);
      setInspectedDetail(null);
      setInspectedFrame(null);
      setEmptyHint("No matching frame selected.");
      onRememberRaw("stream", undefined);
      return;
    }

    const match = visibleRows.find((row) => row.id === selectedId);
    if (!match) {
      void inspect(visibleRows[0], false);
      return;
    }
    if (match.verdict_id && match.verdict_id !== selectedVerdictId) {
      void inspect(match, false);
    }
  }, [inspect, onRememberRaw, selectedId, selectedVerdictId, visibleRows]);

  const liveTimeline = useCallback(
    (frame: EventFrame): TimelineItem[] => {
      return [...pairedLive]
        .reverse()
        .filter(
          (row) =>
            row.session_id === frame.session_id &&
            String(row.ts ?? "") <= String(frame.ts ?? ""),
        )
        .map((row) => ({
          tool: row.tool,
          verdict: actionOf(row),
          args_summary: row.args ? pretty(row.args) : "",
        }));
    },
    [pairedLive],
  );

  const timeline = useMemo<TimelineItem[]>(() => {
    if (!inspectedDetail || !inspectedFrame) return [];
    return inspectedDetail.timeline || liveTimeline(inspectedFrame);
  }, [inspectedDetail, inspectedFrame, liveTimeline]);

  const stepCount = inspectedDetail?.step ?? timeline.length;

  useEffect(() => {
    const slice = timeline.slice(0, stepCount);
    const names = [...new Set(slice.map((item) => item.tool).filter(Boolean))] as string[];
    if (!names.length) {
      roleCacheKeyRef.current = "";
      setRibbonAudit({ status: "empty" });
      return;
    }
    const cacheKey = names.join(",");
    if (cacheKey === roleCacheKeyRef.current) return;
    roleCacheKeyRef.current = cacheKey;
    let cancelled = false;
    setRibbonAudit({ status: "loading" });

    apiFetch<ManifestAuditResponse>("/audit/manifest", {
      method: "POST",
      body: { tools: names.map((name) => ({ name })) },
    })
      .then((audit) => {
        if (!cancelled) setRibbonAudit({ status: "ready", data: audit });
      })
      .catch((error) => {
        if (!cancelled) {
          setRibbonAudit({
            status: "error",
            message: error instanceof Error ? error.message : String(error),
          });
        }
      });

    return () => {
      cancelled = true;
    };
  }, [stepCount, timeline]);

  const loadRecorded = useCallback(async () => {
    const ticket = ++recordingVersionRef.current;
    try {
      const response = await apiFetch<IncidentsResponse>(
        "/incidents?source=benchmark&limit=150",
      );
      if (ticket !== recordingVersionRef.current) return;
      setRecorded(response.incidents);
      setSelectedId(undefined);
      setSelectedVerdictId(undefined);
      ++selectionVersionRef.current;
      setSource("recorded");
    } catch (error) {
      onToast(error instanceof Error ? error.message : String(error));
    }
  }, [onToast]);

  const switchToLive = useCallback(() => {
    ++recordingVersionRef.current;
    ++selectionVersionRef.current;
    setSource("live");
    setSelectedId(undefined);
    setSelectedVerdictId(undefined);
    setInspectedDetail(null);
    setInspectedFrame(null);
    setEmptyHint("Select a live frame to inspect its session and evidence.");
    onRememberRaw("stream", undefined);
  }, [onRememberRaw]);

  const moveFrame = useCallback(
    (delta: number) => {
      if (!visibleRows.length) return;
      const index = visibleRows.findIndex((frame) => frame.id === selectedId);
      const target =
        visibleRows[Math.max(0, Math.min(visibleRows.length - 1, index + delta))];
      void inspect(target, false);
      requestAnimationFrame(() => {
        const pressed = listRef.current?.querySelector<HTMLElement>(
          '[aria-pressed="true"]',
        );
        pressed?.scrollIntoView({
          block: "nearest",
          behavior: window.matchMedia("(prefers-reduced-motion: reduce)").matches
            ? "instant"
            : "smooth",
        });
      });
    },
    [inspect, selectedId, visibleRows],
  );

  const focusFilter = useCallback(() => {
    filterInputRef.current?.focus();
  }, []);

  useEffect(() => {
    registerStreamControls({
      receiveFrame,
      syncFrames: () => void syncFrames(),
      moveFrame,
      focusFilter,
    });
  }, [focusFilter, moveFrame, receiveFrame, registerStreamControls, syncFrames]);

  const renderInspectorContent = () => {
    if (!inspectedDetail || !inspectedFrame) {
      return <p>{emptyHint}</p>;
    }

    const detail = inspectedDetail;
    const frame = inspectedFrame;
    const chain = detail.audit_chain_status || "unchecked";
    const reason = reasonOf(detail) || reasonOf(frame);
    const [stage, detector] = classifyFrameStage(frame);
    const evidence = detail.evidence || {};
    const args = frame.args || evidence.args || {};
    const action = actionOf(frame) || actionOf(detail);

    let title = detail.title || frame.tool || "Unknown tool";
    let fields: FactEntry[] = [];
    if (stage === "0B") {
      title = `Boundary policy ${action || ""} on ${frame.tool || ""}`.trim();
      fields = [["Boundary rule", reason]];
    } else if (stage === "0A") {
      title = `Tool integrity decision on ${frame.tool || ""}`.trim();
      fields = [["Pin / metadata check", reason]];
    } else if (detector === "canary") {
      const match = reason.match(
        /Canary token detected in args:\s*([^\s(]+)(?:\s*\((.*?)-decoded\))?/i,
      );
      fields = [
        ["Canary match", evidence.matched || match?.[1]],
        [
          "Encoding chain",
          evidence.encoding ||
            match?.[2] ||
            (match || evidence.matched ? "Plaintext" : null),
        ],
      ];
    } else if (detector === "decoy") {
      fields = [
        ["Decoy tool", frame.tool],
        ["Trigger", reason],
      ];
    } else if (stage === "1B") {
      fields = [
        ["Outbound sink", frame.tool],
        [
          "Recipient / destination",
          String(args.to || args.recipient || args.url || "") || null,
        ],
        ["Taint / egress evidence", reason],
      ];
    } else if (stage === "2") {
      if (action === "block" || action === "alert") {
        title = `Behavioral ML ${action} on ${frame.tool || ""}`.trim();
      }
      fields = [
        ["ML score", detail.score ?? frame.verdict?.score ?? null],
        [
          "Current calibrated threshold",
          calibratedThreshold != null ? calibratedThreshold.toFixed(6) : null,
        ],
        ["Detector reason", reason],
      ];
    }

    fields = fields.filter(([, value]) => value != null && value !== "");
    const entry = detail.id || frame.id;

    const baseFacts: FactEntry[] = [
      ["Session", detail.session_id],
      ["Decision", detail.action || actionOf(frame) || "Awaiting verdict"],
      ...(!fields.some(([, value]) => value === reason) && reason
        ? [["Reason", reason] as FactEntry]
        : []),
    ];

    const exportMarkdown = async () => {
      try {
        const report =
          detail.source && entry.startsWith("INC-")
            ? await apiFetch<string>(
                `/incidents/${encodeURIComponent(entry)}/report?format=md`,
                { asText: true },
              )
            : ["# MCP frame", entry, "## Observed event", pretty(detail)].join("\n\n");
        downloadFile(`${entry}.md`, report, "text/markdown");
      } catch (error) {
        onToast(error instanceof Error ? error.message : String(error));
      }
    };

    const ribbonRoles: Array<[string, string[]]> = ribbonAudit.data
      ? [
          ["Ingress", ribbonAudit.data.ingress_tools],
          ["Sensitive Read", ribbonAudit.data.sensitive_read_tools],
          ["Sink", ribbonAudit.data.outbound_sink_tools],
        ]
      : [];

    return (
      <>
        <div>
          <h3>{title}</h3>
          <small>
            {detail.source === "benchmark" ? "Recorded benchmark" : "Live gateway"}
          </small>
        </div>

        <div className="chips">
          <Chip tone={actionTone(chain)}>{`MCP08 · ${chain}`}</Chip>
          {stage ? <Chip>{`Stage ${stage} · ${detector}`}</Chip> : null}
        </div>

        <div className="inspector-tools actions">
          <button type="button" onClick={() => onOpenDrawer(detail)}>
            Raw JSON
          </button>
          <button
            type="button"
            onClick={() =>
              downloadFile(`${entry}.json`, pretty(detail), "application/json")
            }
          >
            Export JSON
          </button>
          <button type="button" onClick={() => void exportMarkdown()}>
            Export MD
          </button>
        </div>

        <Facts entries={baseFacts} />
        {fields.length > 0 && <Facts entries={fields} />}

        <h3>Session Taint Ribbon</h3>
        <div className="ribbon">
          {ribbonAudit.status === "empty" && "No observed tool calls."}
          {ribbonAudit.status === "loading" && "Classifying observed tools…"}
          {ribbonAudit.status === "error" && ribbonAudit.message}
          {ribbonAudit.status === "ready" &&
            ribbonRoles.map(([label, observed], idx) => (
              <Fragment key={label}>
                {idx > 0 ? " → " : null}
                <Chip
                  tone={observed.length ? "info" : ""}
                  title={observed.join(", ")}
                >
                  {`${label} · ${observed.length ? "seen" : "unseen"}`}
                </Chip>
              </Fragment>
            ))}
        </div>
        <small>
          Highlighted roles are inferred from tool names seen through this step,
          including blocked attempts.
        </small>

        <h3>Timeline</h3>
        <ol className="timeline">
          {timeline.map((item, idx) => (
            <li key={`${item.step ?? idx}-${item.tool ?? ""}`}>
              <strong className={item.is_incident ? "warn" : undefined}>
                {item.tool || "Unknown tool"}
              </strong>
              {" · "}
              {item.verdict || "tools/call"}
              <small>{item.args_summary || ""}</small>
            </li>
          ))}
        </ol>
      </>
    );
  };

  const lat = overview?.latency_ms;
  const formatMs = (value: number | null | undefined) =>
    value == null ? "—" : `${value} ms`;
  const detectorCounts = Object.entries(overview?.by_detector ?? {}).filter(
    ([, count]) => count > 0,
  );

  return (
    <section
      className="workspace"
      id="stream"
      aria-labelledby="stream-title"
      hidden={hidden}
    >
      <div className="toolbar">
        <h1 id="stream-title">Interceptor</h1>
        <div id="kpis" className="filters">
          {(["all", "allow", "alert", "block"] as FrameFilter[]).map((key) => {
            const count =
              key === "all"
                ? allRows.length
                : allRows.filter((f) => actionOf(f) === key).length;
            return (
              <button
                key={key}
                type="button"
                data-filter={key}
                aria-pressed={filter === key}
                onClick={() => setFilter(key)}
              >
                {`${key[0].toUpperCase()}${key.slice(1)} (${count})`}
              </button>
            );
          })}
          <small>{`Sessions: ${sessionCount}`}</small>
        </div>
        <input
          ref={filterInputRef}
          id="frame-filter"
          type="search"
          placeholder="Filter calls  /"
          aria-label="Filter calls"
          value={searchQuery}
          onChange={(e) => setSearchQuery(e.target.value)}
        />
        <div ref={sourceSegmentsRef} className="segments">
          <button
            id="live-source"
            type="button"
            aria-pressed={source === "live"}
            onClick={switchToLive}
          >
            Live
          </button>
          <button
            id="recorded-source"
            type="button"
            aria-pressed={source === "recorded"}
            onClick={() => void loadRecorded()}
          >
            Recorded
          </button>
        </div>
      </div>

      <div className="grid panes">
        <section className="card stream-pane">
          <div id="frames">
            {!visibleRows.length ? (
              allRows.length ? (
                <p className="empty">No matching calls.</p>
              ) : (
                <div className="empty">
                  <h3>
                    {source === "live"
                      ? "Waiting for gateway calls"
                      : "No recorded incidents available"}
                  </h3>
                  <p>
                    {source === "live"
                      ? "Calls appear here as the gateway processes them."
                      : "Return to live traffic or compare a scenario in the lab."}
                  </p>
                  <div className="actions">
                    <button
                      type="button"
                      className="primary"
                      onClick={() =>
                        source === "live" ? void loadRecorded() : switchToLive()
                      }
                    >
                      {source === "live" ? "Load recorded trace" : "Return to live"}
                    </button>
                    <a
                      className="button"
                      href="#lab"
                      onClick={(e) => {
                        e.preventDefault();
                        onSelectWorkspace("lab");
                      }}
                    >
                      Open Attack Lab
                    </a>
                  </div>
                </div>
              )
            ) : (
              <>
                <div className="frame-columns frame-head" aria-hidden="true">
                  <span>Time</span>
                  <span>Tool</span>
                  <span>Stage / detector</span>
                  <span>Latency</span>
                  <span>Verdict</span>
                  <span>Session</span>
                </div>
                <div ref={listRef} className="frame-list" aria-label="Gateway calls">
                  {visibleRows.map((frame) => {
                    const action =
                      actionOf(frame) ||
                      (frame.protected === false ? "unprotected" : "pending");
                    const [stage, name] = classifyFrameStage(frame);
                    const stageLabel = stage ? `${stage} · ${name}` : name;
                    const timeStr = String(frame.ts || "").slice(11, 19);
                    const toolStr = frame.tool || "Unknown tool";
                    const sessionStr = frame.session_id || "—";
                    const hasLatency = Number.isFinite(frame.latency);
                    const barWidth = hasLatency
                      ? (32 * (frame.latency as number)) / maxLatency
                      : 0;

                    return (
                      <button
                        key={frame.id}
                        type="button"
                        className="frame frame-columns"
                        data-id={frame.id}
                        aria-pressed={selectedId === frame.id}
                        onClick={() => void inspect(frame)}
                      >
                        <span title={timeStr}>{timeStr}</span>
                        <span title={toolStr}>{toolStr}</span>
                        <span title={stageLabel}>{stageLabel}</span>
                        <span className="waterfall">
                          {hasLatency ? (
                            <i style={{ width: `${barWidth}px` }} />
                          ) : null}
                          {hasLatency ? `${frame.latency} ms` : "—"}
                        </span>
                        <Chip tone={actionTone(action)}>{action}</Chip>
                        <span title={sessionStr}>{sessionStr}</span>
                      </button>
                    );
                  })}
                </div>
              </>
            )}
          </div>
        </section>

        <aside
          ref={inspectorRef}
          id="inspector"
          className="card inspector stack"
          aria-labelledby="inspector-title"
        >
          <h2 id="inspector-title">Frame &amp; Taint Inspector</h2>
          <div id="inspection" className="stack">
            {renderInspectorContent()}
          </div>
        </aside>
      </div>

      <details className="telemetry-line">
        <summary>Decision telemetry</summary>
        <span id="latency">
          {`Median ${formatMs(lat?.median)}  ·  p95 ${formatMs(lat?.p95)}  ·  ${
            lat?.n ?? "—"
          } paired`}
        </span>
        <span id="detectors">
          {detectorCounts.length
            ? detectorCounts.map(([name, count]) => `${name} ${count}`).join("  ·  ")
            : "No detector hits"}
        </span>
      </details>
    </section>
  );
}
