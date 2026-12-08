import { useEffect } from "react";
import type { RefObject } from "react";
import type { EventFrame } from "../types/api";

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

export function classifyFrameStage(frame: EventFrame): [string, string] {
  const detector = String(frame.verdict?.detector || frame.detector || "none")
    .trim()
    .toLowerCase();
  const reason = reasonOf(frame);
  if (
    detector === "mcp03" ||
    /rug.pull|metadata poisoning|tool quarantined|definition mutated/i.test(reason)
  ) {
    return ["0A", "MCP03"];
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
  const action = actionOf(frame) || "";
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

export function useSegmentedIndicator(
  groupRef: RefObject<HTMLElement | null>,
  depKey: unknown,
): void {
  useEffect(() => {
    const group = groupRef.current;
    if (!group) return;

    const align = () => {
      const active = group.querySelector<HTMLElement>(
        '[aria-current="page"], [aria-pressed="true"]',
      );
      if (!active || !active.offsetWidth) return;
      group.style.setProperty("--indicator-x", `${active.offsetLeft}px`);
      group.style.setProperty("--indicator-w", `${active.offsetWidth}px`);
      group.style.setProperty("--indicator-h", `${active.offsetHeight}px`);
    };

    align();
    const ro = new ResizeObserver(align);
    ro.observe(group);
    let cancelled = false;
    document.fonts?.ready?.then(() => {
      if (!cancelled) align();
    });

    return () => {
      cancelled = true;
      ro.disconnect();
    };
  }, [groupRef, depKey]);
}
