import type { EventFrame, LedgerResponse } from "../types/api";
import type { AggregateAttribution } from "../types/workbench";

const TRUSTED_SERVER_ID_RE = /^[a-z][a-z0-9-]{0,31}$/;

// Tagged filter/correlation keys cannot collide with any valid configured server_id
// matching [a-z][a-z0-9-]{0,31} (which forbids ":").
export const SERVER_FILTER_ALL = "all:";
export const SERVER_FILTER_GATEWAY = "gateway:";
export const SERVER_FILTER_UNATTRIBUTED = "unattributed:";
export const GATEWAY_OWNED_DISPLAY_LABEL = "Gateway (internal)";
const SERVER_KEY_PREFIX = "server:";

export type AggregateServerRef =
  | { kind: "gateway" }
  | { kind: "server"; serverId: string }
  | { kind: "unattributed" };

export function serverFilterKeyForId(serverId: string): string {
  return `${SERVER_KEY_PREFIX}${serverId}`;
}

export function trustedAggregate(frame: { aggregate?: AggregateAttribution }): AggregateAttribution | undefined {
  const agg = frame.aggregate;
  if (!agg || typeof agg !== "object") return undefined;
  return agg;
}

export function aggregateServerRef(frame: { aggregate?: AggregateAttribution }): AggregateServerRef {
  const agg = trustedAggregate(frame);
  if (!agg) return { kind: "unattributed" };
  if (agg.gateway_owned === true) return { kind: "gateway" };
  if (typeof agg.server_id === "string" && TRUSTED_SERVER_ID_RE.test(agg.server_id)) {
    return { kind: "server", serverId: agg.server_id };
  }
  return { kind: "unattributed" };
}

export function aggregateServerIdentity(frame: { aggregate?: AggregateAttribution }): string {
  const ref = aggregateServerRef(frame);
  if (ref.kind === "gateway") return SERVER_FILTER_GATEWAY;
  if (ref.kind === "server") return serverFilterKeyForId(ref.serverId);
  return SERVER_FILTER_UNATTRIBUTED;
}

export function aggregateServerChipLabel(frame: { aggregate?: AggregateAttribution }): string | undefined {
  const ref = aggregateServerRef(frame);
  if (ref.kind === "gateway") return GATEWAY_OWNED_DISPLAY_LABEL;
  if (ref.kind === "server") return ref.serverId;
  return undefined;
}

export function aggregateServerLabel(frame: { aggregate?: AggregateAttribution }): string {
  return aggregateServerChipLabel(frame) ?? "—";
}

export function serverFilterOptionLabel(filterKey: string): string {
  if (filterKey === SERVER_FILTER_ALL) return "All servers";
  if (filterKey === SERVER_FILTER_GATEWAY) return GATEWAY_OWNED_DISPLAY_LABEL;
  if (filterKey === SERVER_FILTER_UNATTRIBUTED) return "unattributed (legacy)";
  if (filterKey.startsWith(SERVER_KEY_PREFIX)) {
    return filterKey.slice(SERVER_KEY_PREFIX.length);
  }
  return filterKey;
}

export function aggregateToolLabel(frame: { tool?: string; aggregate?: AggregateAttribution }): string {
  const agg = trustedAggregate(frame);
  if (agg?.virtual_name) return agg.virtual_name;
  if (agg?.native_name) return agg.native_name;
  return frame.tool || "Unknown tool";
}

export function matchesServerFilter(
  frame: { aggregate?: AggregateAttribution },
  serverFilter: string,
): boolean {
  if (!serverFilter || serverFilter === SERVER_FILTER_ALL) return true;
  return aggregateServerIdentity(frame) === serverFilter;
}

function eventServerKey(frame: EventFrame): string {
  return aggregateServerIdentity(frame);
}

function eventCorrelationKey(frame: EventFrame): string {
  const agg = trustedAggregate(frame);
  const serverKey = eventServerKey(frame);
  if (agg?.call_id && typeof agg.call_id === "string") {
    return JSON.stringify(["agg_call", frame.session_id ?? null, agg.call_id, serverKey]);
  }
  if (serverKey !== SERVER_FILTER_UNATTRIBUTED) {
    return JSON.stringify([
      "agg_tool",
      frame.session_id ?? null,
      serverKey,
      frame.tool ?? agg?.native_name ?? null,
      frame.call_id ?? frame.call_sequence ?? null,
    ]);
  }
  return JSON.stringify([
    "legacy",
    frame.session_id,
    frame.tool,
    frame.call_id ?? frame.call_sequence ?? null,
  ]);
}

function timestampMicros(timestamp: string | undefined): number {
  const str = String(timestamp ?? "");
  const fractional = str.match(/\.(\d+)/)?.[1] || "";
  return Date.parse(str) * 1000 + Number(fractional.padEnd(6, "0").slice(3, 6));
}

export function pairLiveEvents(events: EventFrame[]): EventFrame[] {
  const outcomesByCallKey = new Map<string, string>();
  for (const event of events) {
    if (event.type !== "tool_result") continue;
    const agg = trustedAggregate(event);
    if (agg?.call_id && typeof agg.outcome === "string" && agg.outcome) {
      outcomesByCallKey.set(eventCorrelationKey(event), agg.outcome);
    }
  }

  const pending = new Map<string, EventFrame[]>();
  const rows: EventFrame[] = [];
  const sorted = [...events]
    .filter((event) => event.type === "tool_call" || event.type === "verdict")
    .sort((a, b) => String(a.ts ?? "").localeCompare(String(b.ts ?? "")));

  for (const event of sorted) {
    const key = eventCorrelationKey(event);
    const queue = pending.get(key) || [];
    const resultOutcome = outcomesByCallKey.get(key);
    if (event.type === "tool_call") {
      const call: EventFrame = {
        ...event,
        ...(event.aggregate
          ? {
              aggregate: {
                ...event.aggregate,
                ...(resultOutcome && !event.aggregate.outcome ? { outcome: resultOutcome } : {}),
              },
            }
          : {}),
      };
      queue.push(call);
      pending.set(key, queue);
      rows.push(call);
    } else {
      const call = queue.shift();
      if (call) {
        call.type = "verdict";
        call.verdict = event.verdict;
        call.verdict_id = event.id;
        call.delegation = event.delegation ?? call.delegation;
        call.policy = event.policy ?? call.policy;
        if (call.aggregate || event.aggregate) {
          const mergedAgg: AggregateAttribution = {
            ...call.aggregate,
            ...event.aggregate,
          };
          if (resultOutcome && !mergedAgg.outcome) {
            mergedAgg.outcome = resultOutcome;
          }
          call.aggregate = mergedAgg;
        }
        const latency = (timestampMicros(event.ts) - timestampMicros(call.ts)) / 1000;
        call.latency = Number.isFinite(latency) && latency >= 0 ? latency : undefined;
      } else {
        rows.push({
          ...event,
          ...(event.aggregate && resultOutcome && !event.aggregate.outcome
            ? { aggregate: { ...event.aggregate, outcome: resultOutcome } }
            : {}),
        });
      }
    }
  }
  return rows.reverse();
}

export function ledgerStatus({ chain_status, checkpoint }: LedgerResponse): string {
  const { verified, anchored_seq, unanchored_tail_events } = checkpoint;
  let coverage = "unanchored";
  if (verified && unanchored_tail_events === 0) {
    coverage = "fully anchored";
  } else if (anchored_seq !== null && unanchored_tail_events !== null && unanchored_tail_events > 0) {
    coverage = `anchored #${anchored_seq} · +${unanchored_tail_events} tail`;
  }
  return `MCP08 · ${chain_status} · ${coverage}`;
}

export function pretty(value: unknown): string {
  return JSON.stringify(value, null, 2);
}

export function downloadFile(filename: string, content: string, type: string): void {
  const url = URL.createObjectURL(new Blob([content], { type }));
  const link = document.createElement("a");
  link.href = url;
  link.download = filename;
  link.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

const ACTION_TONES: Record<string, string> = {
  allow: "good",
  block: "bad",
  alert: "warn",
  verified: "good",
  failed: "bad",
};

export function actionTone(action?: string | null): string {
  if (!action) return "";
  return ACTION_TONES[action] || "";
}

export function actionOf(frame: EventFrame): string | undefined {
  return frame.verdict?.action || frame.action;
}

export function reasonOf(frame: EventFrame): string {
  return frame.verdict?.reason || frame.reason || "";
}

export function shortDigest(digest: string | undefined): string {
  if (!digest) return "—";
  return digest.length > 23 ? `${digest.slice(0, 19)}…` : digest;
}

export function policyDriftTone(status: string | undefined): string {
  switch (status) {
    case "clean":
      return "good";
    case "warn":
    case "incomplete_catalog":
      return "warn";
    case "quarantine":
    case "fail_catalog":
      return "bad";
    default:
      return "info";
  }
}

export function policyDriftLabel(status: string | undefined): string {
  switch (status) {
    case "not_checked":
      return "Not checked";
    case "incomplete_catalog":
      return "Incomplete catalog";
    case "clean":
      return "Clean";
    case "warn":
      return "Missing-tool warning";
    case "quarantine":
      return "Quarantined drift";
    case "fail_catalog":
      return "Catalog rejected";
    default:
      return status || "Unknown";
  }
}

export function canaryEvidence(reason: string) {
  return reason.match(/Canary token detected in args:\s*([^\s(]+)(?:\s*\((.*?)-decoded\))?/i);
}

export function classifyFrameStage(frame: EventFrame): [string, string] {
  const detector = String(frame.verdict?.detector || frame.detector || "none")
    .trim()
    .toLowerCase();
  const reason = reasonOf(frame);
  const tool = frame.tool || "";
  const action = actionOf(frame) || "";
  const policyFlag = ["", "none", "policy", "boundary"].includes(detector) &&
    ["block", "alert"].includes(action);
  if (
    detector === "sep-2663" ||
    /\bSEP-2663\b/i.test(reason) ||
    (policyFlag && (/^(?:tasks\/|notifications\/(?:tasks\/|cancelled$))/.test(tool) || /task-shaped/.test(reason)))
  ) {
    return ["0B", "SEP-2663"];
  }
  if (
    detector === "mcp03" ||
    (policyFlag && /^(?:skills\/|skill:)/.test(tool)) ||
    /\bMCP03\b|rug.pull|metadata poisoning|tool quarantined|definition mutated/i.test(reason)
  ) {
    const boundary = /\bstage\s*0b\b|extension disabled|(?:invalid|undeclared) skill (?:directory|resource|uri)|not advertised/i.test(reason);
    return [boundary ? "0B" : "0A", "MCP03"];
  }
  if (
    ["boundary", "tool not advertised"].includes(detector) ||
    /not advertised|unadvertised tool|exceed maximum|outside (?:the )?sandbox|path traversal/i.test(
      reason,
    )
  ) {
    return ["0B", "boundary"];
  }
  if (/detector error/i.test(reason)) {
    return ["", "detector error"];
  }
  if (["", "none", "policy"].includes(detector) && ["block", "alert"].includes(action)) {
    return ["0B", "boundary"];
  }
  if (detector === "canary" || detector === "decoy") {
    return ["1A", detector];
  }
  if (detector === "egress") {
    return ["1B", detector];
  }
  if (detector === "ml") {
    return ["2", "ML"];
  }
  return ["", detector && detector !== "none" ? detector : "—"];
}
