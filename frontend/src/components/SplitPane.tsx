import { useCallback, useEffect, useRef, useState } from "react";
import type { CSSProperties, KeyboardEvent, PointerEvent, ReactNode } from "react";

export interface SplitPaneProps {
  left: ReactNode;
  right: ReactNode;
  storageKey?: string;
  defaultRatio?: number;
  minLeftPx?: number;
  minRightPx?: number;
  className?: string;
  id?: string;
  ariaLabel?: string;
}

const STACKED_QUERY = "(max-width: 850px)";

function readStoredRatio(storageKey: string | undefined, fallback: number): number {
  if (!storageKey) return fallback;
  try {
    const raw = window.localStorage.getItem(storageKey);
    if (raw == null) return fallback;
    const parsed = Number(raw);
    if (Number.isFinite(parsed) && parsed > 0.05 && parsed < 0.95) {
      return parsed;
    }
  } catch {
    // Ignore storage read errors in restricted contexts.
  }
  return fallback;
}

export function SplitPane({
  left,
  right,
  storageKey,
  defaultRatio = 0.5,
  minLeftPx = 240,
  minRightPx = 240,
  className = "",
  id,
  ariaLabel = "Resize panels",
}: SplitPaneProps) {
  const containerRef = useRef<HTMLDivElement>(null);
  const pointerIdRef = useRef<number | null>(null);

  const [ratio, setRatio] = useState<number>(() =>
    readStoredRatio(storageKey, defaultRatio),
  );
  const [dragging, setDragging] = useState(false);
  const [isStacked, setIsStacked] = useState<boolean>(() =>
    typeof window !== "undefined" ? window.matchMedia(STACKED_QUERY).matches : false,
  );

  useEffect(() => {
    const mq = window.matchMedia(STACKED_QUERY);
    const update = () => {
      setIsStacked(mq.matches);
      if (mq.matches) {
        pointerIdRef.current = null;
        setDragging(false);
      }
    };
    update();
    mq.addEventListener("change", update);
    return () => mq.removeEventListener("change", update);
  }, []);

  const clampRatio = useCallback(
    (candidate: number): number => {
      const width = containerRef.current?.getBoundingClientRect().width ?? 0;
      if (width > minLeftPx + minRightPx + 1) {
        const minR = minLeftPx / width;
        const maxR = (width - minRightPx - 1) / width;
        return Math.min(maxR, Math.max(minR, candidate));
      }
      return Math.min(0.85, Math.max(0.15, candidate));
    },
    [minLeftPx, minRightPx],
  );

  const persistRatio = useCallback(
    (next: number) => {
      if (!storageKey) return;
      try {
        window.localStorage.setItem(storageKey, next.toFixed(4));
      } catch {
        // Ignore storage write errors.
      }
    },
    [storageKey],
  );

  const handlePointerDown = (event: PointerEvent<HTMLDivElement>) => {
    if (isStacked || event.button !== 0) return;
    event.preventDefault();
    event.currentTarget.setPointerCapture(event.pointerId);
    pointerIdRef.current = event.pointerId;
    setDragging(true);
  };

  const handlePointerMove = (event: PointerEvent<HTMLDivElement>) => {
    if (pointerIdRef.current !== event.pointerId || !containerRef.current) return;
    const rect = containerRef.current.getBoundingClientRect();
    if (rect.width <= 0) return;
    const next = clampRatio((event.clientX - rect.left) / rect.width);
    setRatio(next);
    persistRatio(next);
  };

  const endDrag = (event: PointerEvent<HTMLDivElement>) => {
    if (pointerIdRef.current !== event.pointerId) return;
    if (event.currentTarget.hasPointerCapture(event.pointerId)) {
      event.currentTarget.releasePointerCapture(event.pointerId);
    }
    pointerIdRef.current = null;
    setDragging(false);
  };

  const handleDoubleClick = () => {
    if (isStacked) return;
    const reset = clampRatio(defaultRatio);
    setRatio(reset);
    if (storageKey) {
      try {
        window.localStorage.removeItem(storageKey);
      } catch {
        // Ignore storage errors.
      }
    }
  };

  const handleKeyDown = (event: KeyboardEvent<HTMLDivElement>) => {
    if (isStacked) return;
    const step = event.shiftKey ? 0.08 : 0.03;
    let next: number | null = null;
    if (event.key === "ArrowLeft") {
      next = clampRatio(ratio - step);
    } else if (event.key === "ArrowRight") {
      next = clampRatio(ratio + step);
    } else if (event.key === "Home") {
      next = clampRatio(0);
    } else if (event.key === "End") {
      next = clampRatio(1);
    }
    if (next == null) return;
    event.preventDefault();
    setRatio(next);
    persistRatio(next);
  };

  const containerStyle = {
    "--split-min-left": `${minLeftPx}px`,
    "--split-min-right": `${minRightPx}px`,
    ...(!isStacked
      ? { "--split-left-track": `calc(${(ratio * 100).toFixed(4)}% - 0.5px)` }
      : {}),
  } as CSSProperties;

  const pct = Math.round(ratio * 100);

  return (
    <div
      ref={containerRef}
      id={id}
      className={className ? `split-pane ${className}` : "split-pane"}
      data-dragging={dragging ? "true" : undefined}
      style={containerStyle}
    >
      <div className="split-pane-pane split-pane-left">
        {left}
      </div>
      <div
        role="separator"
        aria-orientation="vertical"
        aria-label={ariaLabel}
        aria-valuemin={10}
        aria-valuemax={90}
        aria-valuenow={pct}
        tabIndex={isStacked ? -1 : 0}
        className="split-pane-separator"
        title="Drag to resize · Double-click to reset"
        onPointerDown={handlePointerDown}
        onPointerMove={handlePointerMove}
        onPointerUp={endDrag}
        onPointerCancel={endDrag}
        onDoubleClick={handleDoubleClick}
        onKeyDown={handleKeyDown}
      />
      <div className="split-pane-pane split-pane-right">{right}</div>
    </div>
  );
}
