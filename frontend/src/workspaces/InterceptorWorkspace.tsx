import { Fragment, useCallback, useEffect, useMemo, useRef, useState } from "react";
import { apiFetch } from "../api/client";
import { CodeViewer } from "../components/CodeViewer";
import { DelegationTreeGraph } from "../components/DelegationTreeGraph";
import { Chip, Facts } from "../components/Primitives";
import type { FactEntry } from "../components/Primitives";
import { SplitPane } from "../components/SplitPane";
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
  SERVER_FILTER_ALL,
  SERVER_FILTER_GATEWAY,
  SERVER_FILTER_UNATTRIBUTED,
  actionOf,
  actionTone,
  aggregateServerChipLabel,
  aggregateServerIdentity,
  aggregateServerLabel,
  aggregateServerRef,
  aggregateToolLabel,
  canaryEvidence,
  classifyFrameStage,
  downloadFile,
  matchesServerFilter,
  pairLiveEvents,
  policyDriftLabel,
  policyDriftTone,
  pretty,
  reasonOf,
  serverFilterKeyForId,
  serverFilterOptionLabel,
  shortDigest,
} from "../utils/workbench";

type FrameFilter = "all" | "allow" | "alert" | "block";
type StageFilter = "all" | "0A" | "0B" | "1A" | "1B" | "2";
type FrameSource = "live" | "recorded";

const ROW_HEIGHT = 32;
const OVERSCAN = 12;
const HEAD_HEIGHT = 28;
const MAX_LIVE_EVENTS = 10000;
const MAX_ROLE_AUDITS = 64;
const INSPECTOR_VIEWS = ["Summary", "Payload", "Taint & Flow", "Raw JSON"] as const;

const STAGE_FILTERS: Array<{ key: StageFilter; label: string }> = [
  { key: "all", label: "All Stages" },
  { key: "0A", label: "0A" },
  { key: "0B", label: "0B" },
  { key: "1A", label: "1A" },
  { key: "1B", label: "1B" },
  { key: "2", label: "2" },
];

function shortSessionId(id: string): string {
  return id.length > 14 ? `${id.slice(0, 12)}…` : id;
}

function formatMs(value: number | null | undefined): string {
  return typeof value === "number" && Number.isFinite(value) ? `${value.toFixed(2)} ms` : "—";
}

function inferLocalRibbonAudit(names: string[]): ManifestAuditResponse {
  const ingress: string[] = [];
  const sensitive: string[] = [];
  const sinks: string[] = [];
  for (const name of names) {
    const lower = name.toLowerCase();
    if (/(fetch|browse|search|read_email|read_message|get_page|download)/.test(lower)) {
      ingress.push(name);
    }
    if (/(read_file|secret|credential|database|backup|dump_|env|ssn|payroll|user|account)/.test(lower)) {
      sensitive.push(name);
    }
    if (/(send_email|send_message|webhook|http_post|post_url|transfer|delete|remove|rm_rf|write|upload)/.test(lower)) {
      sinks.push(name);
    }
  }
  return {
    server_name: null,
    tool_count: names.length,
    risk_score: 0,
    trifecta_complete: Boolean(ingress.length && sensitive.length && sinks.length),
    ingress_tools: ingress,
    sensitive_read_tools: sensitive,
    outbound_sink_tools: sinks,
    mutation_review_tools: [],
    mcp03_findings: [],
    suggested_profile: { json: {}, toml: "" },
  };
}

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

function incidentIdOf(frame: EventFrame): string | undefined {
  if (frame.source && frame.id?.startsWith("INC-")) return frame.id;
  const action = actionOf(frame);
  if (frame.type === "verdict" && action && ["block", "alert"].includes(action)) {
    const prefix = (frame.verdict_id || frame.id)?.replaceAll("-", "").slice(0, 8);
    if (prefix && /^[a-f\d]{8}$/i.test(prefix)) return `INC-${prefix}`;
  }
  return undefined;
}

function outcomeTone(outcome?: string): string {
  if (!outcome) return "";
  if (outcome === "complete") return "good";
  if (outcome === "blocked" || /error|cancel|denied|reject|uncertain/i.test(outcome)) {
    return "warn";
  }
  return "info";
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
  const outcomesRef = useRef<Map<string, EventFrame>>(new Map());
  const scrollContainerRef = useRef<HTMLDivElement>(null);
  const listRef = useRef<HTMLDivElement>(null);
  const filterInputRef = useRef<HTMLInputElement>(null);
  const inspectorRef = useRef<HTMLElement>(null);

  const selectionVersionRef = useRef(0);
  const recordingVersionRef = useRef(0);
  const refreshTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null);
  const refreshingRef = useRef(false);
  const refreshAgainRef = useRef(false);
  const renderPendingRef = useRef(false);
  const roleAuditCacheRef = useRef<Map<string, ManifestAuditResponse>>(new Map());
  const roleAuditSequenceRef = useRef(0);
  const userPinnedOlderRef = useRef(false);
  const prevTopIdRef = useRef<string | undefined>(undefined);
  const prevFilterKeyRef = useRef("");

  const [liveRevision, setLiveRevision] = useState(0);
  const [recorded, setRecorded] = useState<EventFrame[]>([]);
  const [source, setSource] = useState<FrameSource>("live");
  const [filter, setFilter] = useState<FrameFilter>("all");
  const [stageFilter, setStageFilter] = useState<StageFilter>("all");
  const [serverFilter, setServerFilter] = useState<string>(SERVER_FILTER_ALL);
  const [sessionFilter, setSessionFilter] = useState<string | null>(null);
  const [searchQuery, setSearchQuery] = useState("");
  const [scrollTop, setScrollTop] = useState(0);
  const [viewportHeight, setViewportHeight] = useState(600);
  const [pendingNewCount, setPendingNewCount] = useState(0);
  const [selectedId, setSelectedId] = useState<string | undefined>(undefined);
  const [selectedVerdictId, setSelectedVerdictId] = useState<string | undefined>(undefined);
  const [inspectedDetail, setInspectedDetail] = useState<EventFrame | IncidentDetail | null>(null);
  const [inspectedFrame, setInspectedFrame] = useState<EventFrame | null>(null);
  const [inspectorView, setInspectorView] = useState<(typeof INSPECTOR_VIEWS)[number]>("Summary");
  const [emptyHint, setEmptyHint] = useState(
    "Select a frame to inspect its session and evidence.",
  );
  const [overview, setOverview] = useState<OverviewLiveResponse | null>(null);
  const [ribbonAudit, setRibbonAudit] = useState<{
    status: "loading" | "empty" | "ready" | "error";
    data?: ManifestAuditResponse;
    message?: string;
  }>({ status: "empty" });

  const storeFrame = useCallback((frame: EventFrame) => {
    if (!frame.id || !frame.type) return;
    if (frame.type === "tool_result") {
      if (frame.aggregate?.call_id && frame.aggregate?.outcome) {
        const outcomes = outcomesRef.current;
        if (outcomes.has(frame.id)) outcomes.delete(frame.id);
        outcomes.set(frame.id, frame);
        while (outcomes.size > MAX_LIVE_EVENTS) {
          const oldestKey = outcomes.keys().next().value;
          if (oldestKey === undefined) break;
          outcomes.delete(oldestKey);
        }
      }
      return;
    }
    if (!["verdict", "tool_call"].includes(frame.type)) return;
    const recent = recentRef.current;
    if (recent.has(frame.id)) {
      recent.delete(frame.id);
    }
    recent.set(frame.id, frame);
    while (recent.size > MAX_LIVE_EVENTS) {
      const oldestKey = recent.keys().next().value;
      if (oldestKey === undefined) break;
      recent.delete(oldestKey);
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
    () =>
      pairLiveEvents([
        ...recentRef.current.values(),
        ...outcomesRef.current.values(),
      ]),
    // eslint-disable-next-line react-hooks/exhaustive-deps
    [liveRevision],
  );

  const allRows = source === "live" ? pairedLive : recorded;

  const serverOptions = useMemo(() => {
    const named = new Set<string>();
    let hasGateway = false;
    let hasUnattributed = false;
    for (const frame of allRows) {
      const ref = aggregateServerRef(frame);
      if (ref.kind === "gateway") hasGateway = true;
      else if (ref.kind === "unattributed") hasUnattributed = true;
      else named.add(ref.serverId);
    }
    const opts: Array<{ value: string; label: string }> = [
      { value: SERVER_FILTER_ALL, label: serverFilterOptionLabel(SERVER_FILTER_ALL) },
    ];
    for (const id of [...named].sort()) {
      const key = serverFilterKeyForId(id);
      opts.push({ value: key, label: serverFilterOptionLabel(key) });
    }
    if (hasGateway) {
      opts.push({
        value: SERVER_FILTER_GATEWAY,
        label: serverFilterOptionLabel(SERVER_FILTER_GATEWAY),
      });
    }
    if (hasUnattributed) {
      opts.push({
        value: SERVER_FILTER_UNATTRIBUTED,
        label: serverFilterOptionLabel(SERVER_FILTER_UNATTRIBUTED),
      });
    }
    if (
      serverFilter !== SERVER_FILTER_ALL &&
      !opts.some((opt) => opt.value === serverFilter)
    ) {
      opts.push({
        value: serverFilter,
        label: serverFilterOptionLabel(serverFilter),
      });
    }
    return opts;
  }, [allRows, serverFilter]);

  const visibleRows = useMemo(() => {
    const query = searchQuery.trim().toLowerCase();
    return allRows.filter((frame) => {
      const act = actionOf(frame);
      if (filter !== "all" && act !== filter) return false;
      const [stage] = classifyFrameStage(frame);
      if (stageFilter !== "all" && stage !== stageFilter) return false;
      if (!matchesServerFilter(frame, serverFilter)) return false;
      if (sessionFilter && frame.session_id !== sessionFilter) return false;
      if (!query) return true;
      const agg = frame.aggregate;
      const haystack = [
        frame.tool,
        aggregateServerChipLabel(frame),
        agg?.native_name,
        agg?.virtual_name,
        agg?.outcome,
        frame.session_id,
        ...classifyFrameStage(frame),
        act,
      ]
        .filter(Boolean)
        .join(" ")
        .toLowerCase();
      return haystack.includes(query);
    });
  }, [allRows, filter, searchQuery, serverFilter, sessionFilter, stageFilter]);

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
    if (
      (match.verdict_id && match.verdict_id !== selectedVerdictId) ||
      match.aggregate?.outcome !== inspectedFrame?.aggregate?.outcome
    ) {
      void inspect(match, false);
    }
  }, [
    inspect,
    inspectedFrame?.aggregate?.outcome,
    onRememberRaw,
    selectedId,
    selectedVerdictId,
    visibleRows,
  ]);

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
          aggregate: row.aggregate,
        }));
    },
    [pairedLive],
  );

  const timeline = useMemo<TimelineItem[]>(() => {
    if (!inspectedDetail || !inspectedFrame) return [];
    if (inspectedDetail.timeline) return inspectedDetail.timeline;
    const live = liveTimeline(inspectedFrame);
    if (live.length) return live;
    if (inspectedFrame.tool) {
      return [
        {
          tool: inspectedFrame.tool,
          verdict: actionOf(inspectedFrame),
          args_summary: inspectedFrame.args ? pretty(inspectedFrame.args) : "",
          aggregate: inspectedFrame.aggregate,
        },
      ];
    }
    return [];
  }, [inspectedDetail, inspectedFrame, liveTimeline]);

  const stepCount = inspectedDetail?.step ?? timeline.length;

  useEffect(() => {
    const sequence = ++roleAuditSequenceRef.current;
    const slice = stepCount > 0 ? timeline.slice(0, stepCount) : timeline;
    const names = [...new Set(slice.map((item) => item.tool).filter(Boolean))] as string[];
    if (!names.length) {
      setRibbonAudit({ status: "empty" });
      return;
    }
    const cacheKey = JSON.stringify(names);
    const cache = roleAuditCacheRef.current;
    const cached = cache.get(cacheKey);
    if (cached) {
      setRibbonAudit({ status: "ready", data: cached });
      return;
    }

    setRibbonAudit({ status: "loading" });

    apiFetch<ManifestAuditResponse>("/audit/manifest", {
      method: "POST",
      body: { tools: names.map((name) => ({ name })) },
    })
      .then((audit) => {
        if (sequence !== roleAuditSequenceRef.current) return;
        cache.set(cacheKey, audit);
        if (cache.size > MAX_ROLE_AUDITS) {
          const oldest = cache.keys().next();
          if (!oldest.done) cache.delete(oldest.value);
        }
        setRibbonAudit({ status: "ready", data: audit });
      })
      .catch(() => {
        if (sequence === roleAuditSequenceRef.current) {
          setRibbonAudit({
            status: "ready",
            data: inferLocalRibbonAudit(names),
          });
        }
      });

    return () => {
      roleAuditSequenceRef.current++;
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
      setSessionFilter(null);
      setServerFilter(SERVER_FILTER_ALL);
      setPendingNewCount(0);
      userPinnedOlderRef.current = false;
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
    setSessionFilter(null);
    setServerFilter(SERVER_FILTER_ALL);
    setPendingNewCount(0);
    userPinnedOlderRef.current = false;
    setSelectedId(undefined);
    setSelectedVerdictId(undefined);
    setInspectedDetail(null);
    setInspectedFrame(null);
    setEmptyHint("Select a live frame to inspect its session and evidence.");
    onRememberRaw("stream", undefined);
  }, [onRememberRaw]);

  const hasVisibleRows = visibleRows.length > 0;
  useEffect(() => {
    const el = scrollContainerRef.current;
    if (!el) return;
    const update = () => {
      setViewportHeight(el.clientHeight || 600);
    };
    update();
    const ro = new ResizeObserver(update);
    ro.observe(el);
    return () => ro.disconnect();
  }, [hidden, hasVisibleRows]);

  useEffect(() => {
    const filterKey = `${source}:${filter}:${stageFilter}:${serverFilter}:${sessionFilter ?? ""}:${searchQuery}`;
    if (filterKey !== prevFilterKeyRef.current) {
      prevFilterKeyRef.current = filterKey;
      prevTopIdRef.current = visibleRows[0]?.id;
      setPendingNewCount(0);
      if (scrollContainerRef.current) {
        scrollContainerRef.current.scrollTop = 0;
        setScrollTop(0);
      }
      return;
    }

    if (source !== "live") {
      prevTopIdRef.current = visibleRows[0]?.id;
      setPendingNewCount(0);
      return;
    }

    if (!visibleRows.length) {
      prevTopIdRef.current = undefined;
      return;
    }

    if (!prevTopIdRef.current) {
      prevTopIdRef.current = visibleRows[0].id;
      return;
    }

    const prevTopIdx = visibleRows.findIndex((row) => row.id === prevTopIdRef.current);
    if (prevTopIdx > 0) {
      prevTopIdRef.current = visibleRows[0].id;
      const container = scrollContainerRef.current;
      const scrolledAway = (container?.scrollTop ?? 0) > 16;
      const inspectingOlder =
        userPinnedOlderRef.current && selectedId !== visibleRows[0].id;
      if (scrolledAway || inspectingOlder) {
        setPendingNewCount((n) => n + prevTopIdx);
        if (scrolledAway && container) {
          const lockedTop = container.scrollTop + prevTopIdx * ROW_HEIGHT;
          container.scrollTop = lockedTop;
          setScrollTop(lockedTop);
        }
      }
    } else if (prevTopIdx === -1) {
      prevTopIdRef.current = visibleRows[0].id;
    }
  }, [filter, searchQuery, selectedId, serverFilter, sessionFilter, source, stageFilter, visibleRows]);

  const jumpToLatest = useCallback(() => {
    userPinnedOlderRef.current = false;
    setPendingNewCount(0);
    const container = scrollContainerRef.current;
    if (container) {
      const reduced = window.matchMedia("(prefers-reduced-motion: reduce)").matches;
      container.scrollTo({ top: 0, behavior: reduced ? "instant" : "smooth" });
      setScrollTop(0);
    }
    if (visibleRows[0]) {
      void inspect(visibleRows[0], false);
    }
  }, [inspect, visibleRows]);

  const moveFrame = useCallback(
    (delta: number) => {
      if (!visibleRows.length) return;
      const index = visibleRows.findIndex((frame) => frame.id === selectedId);
      const baseIndex = index < 0 ? 0 : index + delta;
      const targetIndex = Math.max(0, Math.min(visibleRows.length - 1, baseIndex));
      const target = visibleRows[targetIndex];
      userPinnedOlderRef.current = targetIndex > 0;
      if (targetIndex === 0 && (scrollContainerRef.current?.scrollTop ?? 0) <= 16) {
        setPendingNewCount(0);
      }
      void inspect(target, false);

      const container = scrollContainerRef.current;
      if (!container) return;
      const rowTop = targetIndex * ROW_HEIGHT;
      const rowBottom = rowTop + ROW_HEIGHT;
      const visibleAreaHeight = Math.max(
        ROW_HEIGHT,
        container.clientHeight - HEAD_HEIGHT,
      );
      const viewTop = container.scrollTop;
      const viewBottom = viewTop + visibleAreaHeight;
      let nextTop: number | null = null;
      if (rowTop < viewTop) {
        nextTop = rowTop;
      } else if (rowBottom > viewBottom) {
        nextTop = Math.max(0, rowBottom - visibleAreaHeight);
      }
      if (nextTop !== null) {
        const reduced = window.matchMedia("(prefers-reduced-motion: reduce)").matches;
        container.scrollTo({ top: nextTop, behavior: reduced ? "instant" : "smooth" });
      }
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
    const action = actionOf(detail) || actionOf(frame);
    const [stage, detector] = classifyFrameStage({
      ...detail,
      tool: detail.tool || frame.tool,
      detector: detail.detector || frame.verdict?.detector || frame.detector,
      reason,
      action,
    });
    const evidence = detail.evidence || {};
    const payload = frame.args ?? detail.args ?? evidence.args;
    const args = payload ?? {};
    let canary: string | undefined;

    let title = detail.title || frame.tool || "Unknown tool";
    let fields: FactEntry[] = [];
    if (detector === "SEP-2663") {
      title = `Tasks Firewall · ${detail.tool || frame.tool || "Task decision"}`;
      fields = [["Task boundary", reason]];
    } else if (
      detector === "MCP03" &&
      (/^(?:skills\/|skill:)/.test(detail.tool || frame.tool || "") || /\bskills?\b/i.test(reason))
    ) {
      title = `Skills Firewall · ${detail.tool || frame.tool || "Skill decision"}`;
      fields = [[stage === "0B" ? "Skill boundary" : "Skill integrity", reason]];
    } else if (stage === "0B") {
      title = `Boundary policy ${action || ""} on ${frame.tool || ""}`.trim();
      fields = [["Boundary rule", reason]];
    } else if (stage === "0A") {
      title = `Tool integrity decision on ${frame.tool || ""}`.trim();
      fields = [["Pin / metadata check", reason]];
    } else if (detector === "canary") {
      const match = canaryEvidence(reason);
      canary = evidence.matched || match?.[1];
      fields = [
        ["Canary match", canary],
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

    const agg = detail.aggregate ?? frame.aggregate;
    const aggServerId = aggregateServerChipLabel({ aggregate: agg });
    const policyAttr = detail.policy ?? frame.policy;
    const baseFacts: FactEntry[] = [
      ["Session", detail.session_id],
      ["Decision", detail.action || actionOf(frame) || "Awaiting verdict"],
      ...(aggServerId ? [["Server", aggServerId] as FactEntry] : []),
      ...(agg?.native_name ? [["Native tool", agg.native_name] as FactEntry] : []),
      ...(agg?.virtual_name ? [["Virtual tool", agg.virtual_name] as FactEntry] : []),
      ...(agg?.call_id ? [["Call ID", agg.call_id] as FactEntry] : []),
      ...(agg?.generation !== undefined ? [["Generation", agg.generation] as FactEntry] : []),
      ...(agg?.outcome ? [["Outcome", agg.outcome] as FactEntry] : []),
      ...(agg?.binding_id ? [["Binding ID", agg.binding_id] as FactEntry] : []),
      ...(agg?.connection_id ? [["Connection ID", agg.connection_id] as FactEntry] : []),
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
        <header className="inspector-header stack">
          <div className="inspector-event">
            <Chip tone={actionTone(action)}>{action || "Pending"}</Chip>
            <h3 className="mono" title={title}>{title}</h3>
          </div>
          <div className="inspector-navigation">
            <small>{detail.source === "benchmark" ? "Recorded benchmark" : "Live gateway"}</small>
            <div className="segments" role="group" aria-label="Frame inspector view">
              {INSPECTOR_VIEWS.map((view) => (
                <button
                  key={view}
                  type="button"
                  aria-pressed={inspectorView === view}
                  onClick={() => setInspectorView(view)}
                >
                  {view}
                </button>
              ))}
            </div>
          </div>
        </header>
        <div className="inspector-body stack" key={inspectorView}>
          {inspectorView === "Summary" && (
            <>
              <div className="chips">
                <Chip tone={actionTone(chain)}>{`MCP08 · ${chain}`}</Chip>
                {stage ? <Chip>{`Stage ${stage} · ${detector}`}</Chip> : null}
                {aggServerId ? <Chip tone="info">{`Server · ${aggServerId}`}</Chip> : null}
                {agg?.outcome ? (
                  <Chip tone={outcomeTone(agg.outcome)}>{`Outcome · ${agg.outcome}`}</Chip>
                ) : null}
              </div>
              <Facts entries={baseFacts} />
              {fields.length > 0 && <Facts entries={fields} />}
              {policyAttr && (
                <section className="stack policy-attribution-box" aria-label="Historical behavioral policy attribution">
                  <div className="card-head">
                    <h3>Policy attribution (at decision time)</h3>
                    <Chip tone={policyDriftTone(policyAttr.drift_status)}>
                      {policyDriftLabel(policyAttr.drift_status)}
                    </Chip>
                  </div>
                  <Facts
                    entries={[
                      ...(policyAttr.policy_id ? [["Policy ID", policyAttr.policy_id] as FactEntry] : []),
                      [
                        "Policy digest",
                        <details key="digest" className="policy-digest-detail">
                          <summary className="mono" title={policyAttr.policy_digest}>
                            {shortDigest(policyAttr.policy_digest)}
                          </summary>
                          <div className="details-body">
                            <code className="policy-digest-full">{policyAttr.policy_digest}</code>
                          </div>
                        </details>,
                      ],
                      ["Source", policyAttr.source],
                      ["Server ID", policyAttr.server_id],
                      [
                        "Tool roles",
                        policyAttr.tool_roles.length ? (
                          <span className="chips">
                            {policyAttr.tool_roles.map((role) => (
                              <Chip key={role} tone="info">{role}</Chip>
                            ))}
                          </span>
                        ) : (
                          "none"
                        ),
                      ],
                      ["Drift status", `${policyAttr.drift_status} (${policyDriftLabel(policyAttr.drift_status)})`],
                    ]}
                  />
                  <small className="muted">
                    Historical MCP08 snapshot recorded when this verdict was evaluated; does not indicate live gateway policy.
                  </small>
                </section>
              )}
            </>
          )}
          {(inspectorView === "Payload" || inspectorView === "Raw JSON") && (
            <CodeViewer
              language={inspectorView === "Raw JSON" || payload ? "json" : "text"}
              label={inspectorView === "Raw JSON" ? "Raw frame JSON" : "Frame arguments"}
              text={inspectorView === "Raw JSON" ? pretty(detail) : payload ? pretty(payload) : "No arguments recorded."}
              match={canary ? { value: canary, tone: action === "block" ? "bad" : "warn" } : undefined}
            />
          )}
          {inspectorView === "Taint & Flow" && (
            <>
              <DelegationTreeGraph delegation={detail.delegation ?? frame.delegation} />
              <h3>Session Taint Ribbon</h3>
              <div className="ribbon">
                {ribbonAudit.status === "empty" && "No observed tool calls."}
                {ribbonAudit.status === "loading" && "Classifying observed tools…"}
                {ribbonAudit.status === "error" && ribbonAudit.message}
                {ribbonAudit.status === "ready" &&
                  ribbonRoles.map(([label, observed], idx) => (
                    <Fragment key={label}>
                      {idx > 0 ? " → " : null}
                      <Chip tone={observed.length ? "info" : ""} title={observed.join(", ")}>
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
                {timeline.map((item, idx) => {
                  const itemServer = aggregateServerChipLabel(item);
                  const itemTool = aggregateToolLabel(item);
                  return (
                    <li
                      key={`${item.step ?? idx}-${item.aggregate?.call_id ?? ""}-${itemTool}`}
                    >
                      <strong className={item.is_incident ? "warn" : undefined}>
                        {itemServer ? `${itemServer} · ${itemTool}` : itemTool}
                      </strong>
                      {" · "}
                      {item.verdict || "tools/call"}
                      {item.aggregate?.outcome ? ` · ${item.aggregate.outcome}` : ""}
                      <small>{item.args_summary || ""}</small>
                    </li>
                  );
                })}
              </ol>
            </>
          )}
        </div>
        <div className="inspector-tools actions">
          <button type="button" onClick={() => onOpenDrawer(detail)}>Open JSON drawer</button>
          <button type="button" onClick={() => downloadFile(`${entry}.json`, pretty(detail), "application/json")}>
            Export JSON
          </button>
          <button type="button" onClick={() => void exportMarkdown()}>Export MD</button>
        </div>
      </>
    );
  };

  const lat = overview?.latency_ms;
  const detectorCounts = Object.entries(overview?.by_detector ?? {}).filter(
    ([, count]) => count > 0,
  );

  const effectiveHeight = Math.max(ROW_HEIGHT, viewportHeight - HEAD_HEIGHT);
  const firstVisible = Math.floor(scrollTop / ROW_HEIGHT);
  const startIndex = Math.max(0, firstVisible - OVERSCAN);
  const visibleCount = Math.ceil(effectiveHeight / ROW_HEIGHT);
  const endIndex = Math.min(
    visibleRows.length,
    firstVisible + visibleCount + OVERSCAN,
  );
  const windowRows = visibleRows.slice(startIndex, endIndex);
  const totalListHeight = visibleRows.length * ROW_HEIGHT;

  return (
    <section
      className="workspace"
      id="stream"
      aria-labelledby="stream-title"
      hidden={hidden}
    >
      <div className="toolbar">
        <h1 id="stream-title">Interceptor</h1>
        <div id="kpis" className="segments" role="group" aria-label="Verdict filter">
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
        </div>
        <div className="segments" role="group" aria-label="Stage filter">
          {STAGE_FILTERS.map((item) => (
            <button
              key={item.key}
              type="button"
              data-stage={item.key}
              aria-pressed={stageFilter === item.key}
              onClick={() => setStageFilter(item.key)}
            >
              {item.label}
            </button>
          ))}
        </div>
        <select
          id="server-filter"
          className="server-filter-select"
          aria-label="Server filter"
          value={serverFilter}
          onChange={(e) => setServerFilter(e.target.value)}
        >
          {serverOptions.map((opt) => (
            <option key={opt.value} value={opt.value}>
              {opt.label}
            </option>
          ))}
        </select>
        {sessionFilter && (
          <button
            type="button"
            className="chip info session-filter-chip"
            title={`Clear session filter (${sessionFilter})`}
            onClick={() => setSessionFilter(null)}
          >
            <span>{`Session: ${sessionFilter}`}</span>
            <span aria-hidden="true">×</span>
          </button>
        )}
        <input
          ref={filterInputRef}
          id="frame-filter"
          type="search"
          placeholder="Filter calls  /"
          aria-label="Filter calls"
          value={searchQuery}
          onChange={(e) => setSearchQuery(e.target.value)}
        />
        <div className="segments" role="group" aria-label="Traffic source">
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

      <SplitPane
        className="grid panes"
        storageKey="mora.split.stream"
        defaultRatio={0.6}
        minLeftPx={360}
        minRightPx={280}
        ariaLabel="Resize Interceptor stream and inspector"
        left={
          <section className="card stream-pane">
            {source === "live" && pendingNewCount > 0 && (
              <button
                type="button"
                className="chip info new-frames-pill"
                onClick={jumpToLatest}
              >
                {`${pendingNewCount} new ${
                  pendingNewCount === 1 ? "frame" : "frames"
                } ↑`}
              </button>
            )}
            <div
              id="frames"
              ref={scrollContainerRef}
              className="frame-scroll"
              onScroll={(e) => {
                const top = e.currentTarget.scrollTop;
                setScrollTop(top);
                if (
                  top <= 16 &&
                  (!userPinnedOlderRef.current || selectedId === visibleRows[0]?.id)
                ) {
                  setPendingNewCount(0);
                }
              }}
            >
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
                    <span>Server</span>
                    <span>Tool</span>
                    <span>Stage / Detector</span>
                    <span className="latency-heading">Latency</span>
                    <span>Verdict</span>
                    <span>Session</span>
                  </div>
                  <div
                    ref={listRef}
                    className="frame-list"
                    aria-label="Gateway calls"
                    style={{ height: `${totalListHeight}px` }}
                  >
                    <div
                      className="frame-window"
                      style={{
                        transform: `translateY(${startIndex * ROW_HEIGHT}px)`,
                      }}
                    >
                      {windowRows.map((frame, offset) => {
                        const rowIndex = startIndex + offset;
                        const action =
                          actionOf(frame) ||
                          (frame.protected === false ? "unprotected" : "pending");
                        const [stage, name] = classifyFrameStage(frame);
                        const stageLabel = stage ? `${stage} · ${name}` : name;
                        const timeStr = String(frame.ts || "").slice(11, 19);
                        const serverKey = aggregateServerIdentity(frame);
                        const serverLabel = aggregateServerLabel(frame);
                        const toolStr = aggregateToolLabel(frame);
                        const toolTitle = frame.aggregate
                          ? [
                              frame.aggregate.virtual_name
                                ? `virtual: ${frame.aggregate.virtual_name}`
                                : null,
                              frame.aggregate.native_name
                                ? `native: ${frame.aggregate.native_name}`
                                : null,
                              frame.aggregate.generation !== undefined
                                ? `gen: ${frame.aggregate.generation}`
                                : null,
                              frame.aggregate.outcome
                                ? `outcome: ${frame.aggregate.outcome}`
                                : null,
                            ]
                              .filter(Boolean)
                              .join(" · ")
                          : toolStr;
                        const sessionId = frame.session_id || "";
                        const sessionStr = sessionId || "—";
                        const latency = formatMs(frame.latency);

                        return (
                          <div
                            key={frame.id}
                            role="button"
                            tabIndex={0}
                            className="frame frame-columns"
                            data-stripe={rowIndex % 2}
                            data-id={frame.id}
                            aria-pressed={selectedId === frame.id}
                            onClick={() => {
                              userPinnedOlderRef.current = rowIndex > 0;
                              if (
                                rowIndex === 0 &&
                                (scrollContainerRef.current?.scrollTop ?? 0) <= 16
                              ) {
                                setPendingNewCount(0);
                              }
                              void inspect(frame);
                            }}
                            onKeyDown={(e) => {
                              if (e.target !== e.currentTarget) return;
                              if (e.key === "Enter" || e.key === " ") {
                                e.preventDefault();
                                userPinnedOlderRef.current = rowIndex > 0;
                                void inspect(frame);
                              }
                            }}
                          >
                            <span title={timeStr}>{timeStr}</span>
                            {serverLabel !== "—" ? (
                              <button
                                type="button"
                                className="server-id-btn"
                                title={`Filter server ${serverLabel}`}
                                aria-pressed={serverFilter === serverKey}
                                onClick={(e) => {
                                  e.stopPropagation();
                                  setServerFilter((prev) =>
                                    prev === serverKey ? SERVER_FILTER_ALL : serverKey,
                                  );
                                }}
                              >
                                {serverLabel}
                              </button>
                            ) : (
                              <span className="muted">—</span>
                            )}
                            <span title={toolTitle}>{toolStr}</span>
                            {name === "MCP03" || name === "SEP-2663" ? (
                              <Chip title={stageLabel}>{stageLabel}</Chip>
                            ) : (
                              <span title={stageLabel}>{stageLabel}</span>
                            )}
                            <span className="frame-latency" title={latency}>{latency}</span>
                            <Chip tone={actionTone(action)}>{action}</Chip>
                            {sessionId ? (
                              <button
                                type="button"
                                className="session-id"
                                title={`Filter session ${sessionStr}`}
                                aria-pressed={sessionFilter === sessionId}
                                onClick={(e) => {
                                  e.stopPropagation();
                                  setSessionFilter((prev) =>
                                    prev === sessionId ? null : sessionId,
                                  );
                                }}
                              >
                                {shortSessionId(sessionId)}
                              </button>
                            ) : (
                              <span>—</span>
                            )}
                          </div>
                        );
                      })}
                    </div>
                  </div>
                </>
              )}
            </div>
          </section>
        }
        right={
          <aside
            ref={inspectorRef}
            id="inspector"
            className="card inspector stack"
            aria-labelledby="inspector-title"
          >
            <h2 id="inspector-title">Frame inspector</h2>
            <div id="inspection" className="stack">
              {renderInspectorContent()}
            </div>
          </aside>
        }
      />

      <details className="telemetry-line">
        <summary>Decision telemetry</summary>
        <div className="details-body telemetry-metrics">
          <span>{`${sessionCount} sessions`}</span>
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
        </div>
      </details>
    </section>
  );
}
