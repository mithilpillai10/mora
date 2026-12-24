import type { KeyboardEvent } from "react";
import type { AggregateExposureMode } from "../types/api";

export type TrifectaLeg = "ingress" | "sensitive" | "sink";

export interface TrifectaFlowGraphProps {
  ingressCount: number;
  sensitiveCount: number;
  sinkCount: number;
  trifectaComplete: boolean;
  selectedLeg: TrifectaLeg | null;
  onSelectLeg: (leg: TrifectaLeg | null) => void;
  ingressServers?: number;
  sensitiveServers?: number;
  sinkServers?: number;
  exposureMode?: AggregateExposureMode;
  contributingServers?: string[];
  localServers?: string[];
  serverFilterLabel?: string | null;
  textSummary?: string;
}

interface NodeDef {
  leg: TrifectaLeg;
  label: string;
  count: number;
  serverCount?: number;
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
  ingressServers,
  sensitiveServers,
  sinkServers,
  exposureMode,
  contributingServers,
  localServers,
  serverFilterLabel,
  textSummary,
}: TrifectaFlowGraphProps) {
  const nodes: NodeDef[] = [
    {
      leg: "ingress",
      label: "Untrusted Ingress",
      count: ingressCount,
      serverCount: ingressServers,
      x: 8,
    },
    {
      leg: "sensitive",
      label: "Sensitive Reads",
      count: sensitiveCount,
      serverCount: sensitiveServers,
      x: 240,
    },
    {
      leg: "sink",
      label: "Outbound Sinks",
      count: sinkCount,
      serverCount: sinkServers,
      x: 472,
    },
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

  const derivedSummary =
    textSummary ||
    (exposureMode !== undefined
      ? [
          `Global static exposure: ${exposureMode.replaceAll("_", " ")}`,
          `Ingress ${ingressCount} (${ingressServers ?? 0} srv)`,
          `Sensitive ${sensitiveCount} (${sensitiveServers ?? 0} srv)`,
          `Sinks ${sinkCount} (${sinkServers ?? 0} srv)`,
          contributingServers?.length
            ? `Contributing: ${contributingServers.join(", ")}`
            : null,
          localServers?.length
            ? `Local complete: ${localServers.join(", ")}`
            : null,
          serverFilterLabel
            ? `Detail filtered to server: ${serverFilterLabel}`
            : null,
        ]
          .filter(Boolean)
          .join(" · ")
      : undefined);

  return (
    <div className="trifecta-flow">
      <svg
        viewBox="0 0 660 100"
        role="group"
        aria-label={
          exposureMode !== undefined
            ? "Global cross-server Lethal Trifecta capability flow diagram"
            : "Lethal Trifecta capability flow diagram"
        }
      >
        <defs>
          <marker
            id="trifecta-arrow"
            viewBox="0 0 8 8"
            refX="6"
            refY="4"
            markerWidth="6"
            markerHeight="6"
            orient="auto-start-reverse"
          >
            <path className="trifecta-arrowhead" d="M 0 1 L 7 4 L 0 7 z" />
          </marker>
        </defs>

        {edges.map(([x1, x2]) => (
          <path
            key={x1}
            className="trifecta-edge"
            d={`M ${x1} ${CENTER_Y} L ${x2} ${CENTER_Y}`}
            fill="none"
            markerEnd="url(#trifecta-arrow)"
          />
        ))}

        {nodes.map((node) => {
          const isSelected = selectedLeg === node.leg;
          const active = node.count > 0;
          const dotColor = trifectaComplete
            ? node.leg === "sink"
              ? "var(--critical)"
              : "var(--amber)"
            : active
              ? "var(--active)"
              : "var(--metadata)";
          const toolLabel = `${node.count} ${node.count === 1 ? "tool" : "tools"}`;
          const countLabel =
            node.serverCount !== undefined
              ? `${toolLabel} · ${node.serverCount} srv`
              : toolLabel;
          const ariaParts = [`${node.label}: ${toolLabel}`];
          if (node.serverCount !== undefined) {
            ariaParts.push(
              `across ${node.serverCount} ${node.serverCount === 1 ? "server" : "servers"}`,
            );
          }
          if (serverFilterLabel) {
            ariaParts.push(`(global aggregate; detail filtered to ${serverFilterLabel})`);
          }

          return (
            <g
              key={node.leg}
              className="trifecta-node"
              role="button"
              tabIndex={0}
              aria-pressed={isSelected}
              aria-label={ariaParts.join(" ")}
              onClick={() => handleToggle(node.leg)}
              onKeyDown={(e) => handleKeyDown(e, node.leg)}
            >
              <rect
                x={node.x}
                y={NODE_Y}
                width={NODE_WIDTH}
                height={NODE_HEIGHT}
                rx={6}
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
      {derivedSummary && (
        <p className="trifecta-text-alt" role="note">
          {derivedSummary}
        </p>
      )}
    </div>
  );
}
