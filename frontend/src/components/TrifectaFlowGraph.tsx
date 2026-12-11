import type { KeyboardEvent } from "react";

export type TrifectaLeg = "ingress" | "sensitive" | "sink";

export interface TrifectaFlowGraphProps {
  ingressCount: number;
  sensitiveCount: number;
  sinkCount: number;
  trifectaComplete: boolean;
  selectedLeg: TrifectaLeg | null;
  onSelectLeg: (leg: TrifectaLeg | null) => void;
}

interface NodeDef {
  leg: TrifectaLeg;
  label: string;
  count: number;
  x: number;
}

const NODE_WIDTH = 180;
const NODE_HEIGHT = 60;
const NODE_Y = 20;
const CENTER_Y = NODE_Y + NODE_HEIGHT / 2;

export function TrifectaFlowGraph({
  ingressCount,
  sensitiveCount,
  sinkCount,
  trifectaComplete,
  selectedLeg,
  onSelectLeg,
}: TrifectaFlowGraphProps) {
  const nodes: NodeDef[] = [
    { leg: "ingress", label: "Untrusted Ingress", count: ingressCount, x: 8 },
    { leg: "sensitive", label: "Sensitive Reads", count: sensitiveCount, x: 240 },
    { leg: "sink", label: "Outbound Sinks", count: sinkCount, x: 472 },
  ];

  const handleToggle = (leg: TrifectaLeg) => {
    onSelectLeg(selectedLeg === leg ? null : leg);
  };

  const handleKeyDown = (event: KeyboardEvent<SVGGElement>, leg: TrifectaLeg) => {
    if (event.key === "Enter" || event.key === " ") {
      event.preventDefault();
      handleToggle(leg);
    }
  };

  const edges: Array<[number, number]> = [
    [nodes[0].x + NODE_WIDTH, nodes[1].x - 4],
    [nodes[1].x + NODE_WIDTH, nodes[2].x - 4],
  ];

  return (
    <div className="trifecta-flow">
      <svg
        viewBox="0 0 660 100"
        role="group"
        aria-label="Lethal Trifecta capability flow diagram"
      >
        <defs>
          <linearGradient id="trifecta-risk-grad" x1="0%" y1="0%" x2="100%" y2="0%">
            <stop offset="0%" stopColor="#FBBF24" />
            <stop offset="100%" stopColor="#F87171" />
          </linearGradient>
          <marker
            id="trifecta-arrow-muted"
            viewBox="0 0 8 8"
            refX="6"
            refY="4"
            markerWidth="6"
            markerHeight="6"
            orient="auto-start-reverse"
          >
            <path d="M 0 1 L 7 4 L 0 7 z" fill="#5A6270" />
          </marker>
          <marker
            id="trifecta-arrow-risk"
            viewBox="0 0 8 8"
            refX="6"
            refY="4"
            markerWidth="6"
            markerHeight="6"
            orient="auto-start-reverse"
          >
            <path d="M 0 1 L 7 4 L 0 7 z" fill="#F87171" />
          </marker>
        </defs>

        {edges.map(([x1, x2], index) => {
          const d = `M ${x1} ${CENTER_Y} L ${x2} ${CENTER_Y}`;
          return (
            <g key={index}>
              <path
                d={d}
                fill="none"
                stroke={trifectaComplete ? "url(#trifecta-risk-grad)" : "var(--border)"}
                strokeWidth={trifectaComplete ? 1.5 : 1}
                strokeOpacity={trifectaComplete ? 0.5 : 1}
                markerEnd={
                  trifectaComplete
                    ? "url(#trifecta-arrow-risk)"
                    : "url(#trifecta-arrow-muted)"
                }
              />
              {trifectaComplete && (
                <path
                  className="trifecta-flow-pulse"
                  d={d}
                  fill="none"
                  stroke="url(#trifecta-risk-grad)"
                  strokeWidth={2}
                  strokeLinecap="round"
                />
              )}
            </g>
          );
        })}

        {nodes.map((node) => {
          const isSelected = selectedLeg === node.leg;
          const isDimmed = selectedLeg !== null && !isSelected;
          const active = node.count > 0;
          const stroke = isSelected
            ? "var(--blue)"
            : trifectaComplete
              ? node.leg === "sink"
                ? "var(--critical)"
                : "var(--amber)"
              : active
                ? "var(--metadata)"
                : "var(--border)";
          const dotColor = trifectaComplete
            ? node.leg === "sink"
              ? "var(--critical)"
              : "var(--amber)"
            : active
              ? "var(--blue)"
              : "var(--metadata)";
          const countLabel = `${node.count} ${node.count === 1 ? "tool" : "tools"}`;

          return (
            <g
              key={node.leg}
              className="trifecta-node"
              role="button"
              tabIndex={0}
              aria-pressed={isSelected}
              aria-label={`${node.label}: ${countLabel}`}
              data-selected={isSelected ? "true" : undefined}
              data-dimmed={isDimmed ? "true" : undefined}
              onClick={() => handleToggle(node.leg)}
              onKeyDown={(e) => handleKeyDown(e, node.leg)}
            >
              <rect
                x={node.x}
                y={NODE_Y}
                width={NODE_WIDTH}
                height={NODE_HEIGHT}
                rx={6}
                fill={isSelected ? "var(--surface-3)" : "var(--surface-2)"}
                stroke={stroke}
                strokeWidth={isSelected ? 1.5 : 1}
              />
              <circle cx={node.x + 16} cy={NODE_Y + 22} r={3.5} fill={dotColor} />
              <text
                x={node.x + 26}
                y={NODE_Y + 26}
                fill={active ? "var(--text)" : "var(--muted)"}
                fontSize="12"
                fontWeight="600"
              >
                {node.label}
              </text>
              <text
                x={node.x + 16}
                y={NODE_Y + 45}
                className="mono"
                fill={
                  trifectaComplete
                    ? node.leg === "sink"
                      ? "var(--critical)"
                      : "var(--amber)"
                    : active
                      ? "var(--body)"
                      : "var(--muted)"
                }
                fontSize="11"
              >
                {countLabel}
              </text>
            </g>
          );
        })}
      </svg>
    </div>
  );
}
