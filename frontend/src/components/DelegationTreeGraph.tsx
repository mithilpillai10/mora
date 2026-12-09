import type { DelegationAttribution } from "../types/workbench";
import { Chip } from "./Primitives";

const NODE_WIDTH = 86;
const HOP_GAP = 14;
const NODE_HEIGHT = 46;

function abbreviate(value: string, limit: number): string {
  const chars = Array.from(value);
  return chars.length > limit ? `${chars.slice(0, limit - 1).join("")}…` : value;
}

export function DelegationTreeGraph({ delegation }: { delegation?: DelegationAttribution }) {
  if (!delegation?.chain.length) return null;

  const { chain, acting_agent, sub, depth, root_jti, leaf_jti, inherited_taint } = delegation;
  const width = chain.length * (NODE_WIDTH + HOP_GAP) - HOP_GAP + 2;
  const height = NODE_HEIGHT + 2;

  return (
    <section className="delegation-tree stack">
      <h3>Delegation chain</h3>
      <div className="delegation-flow" tabIndex={0} role="group" aria-label="Delegation hops">
        <svg
          width={width}
          height={height}
          viewBox={`0 0 ${width} ${height}`}
          role="img"
          aria-label={`${chain.map((agent, index) => `DT_${index} ${agent}`).join(" → ")}. Acting agent ${acting_agent}.`}
        >
          {chain.map((agent, index) => {
            const x = 1 + index * (NODE_WIDTH + HOP_GAP);
            const active = index === chain.length - 1 && agent === acting_agent;
            return (
              <g key={agent} transform={`translate(${x} 1)`}>
                <title>{active ? `${agent} · acting agent` : agent}</title>
                {index > 0 && (
                  <path d={`M ${-HOP_GAP} 23 H -3 M -7 19 L -3 23 L -7 27`} fill="none" stroke="var(--muted)" />
                )}
                <rect
                  width={NODE_WIDTH}
                  height={NODE_HEIGHT}
                  rx={6}
                  fill={active ? "var(--surface-3)" : "var(--surface-2)"}
                  stroke={active ? "var(--blue)" : "var(--border)"}
                />
                <text x={8} y={17} fill={active ? "var(--blue)" : "var(--muted)"} fontSize={9}>
                  {`DT_${index}${active ? " · acting" : ""}`}
                </text>
                <text x={8} y={34} fill="var(--text)" fontSize={11}>
                  {abbreviate(agent, 10)}
                </text>
              </g>
            );
          })}
        </svg>
      </div>
      <div className="chips">
        <Chip title={sub}>sub {abbreviate(sub, 22)}</Chip>
        <Chip>depth {depth}</Chip>
        <Chip title={root_jti}>root_jti {abbreviate(root_jti, 12)}</Chip>
        <Chip title={leaf_jti}>leaf_jti {abbreviate(leaf_jti, 12)}</Chip>
        <Chip tone={inherited_taint ? "warn" : ""}>{inherited_taint ? "taint inherited" : "clean"}</Chip>
      </div>
    </section>
  );
}
