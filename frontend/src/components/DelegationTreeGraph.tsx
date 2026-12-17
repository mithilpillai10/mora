import type { DelegationAttribution } from "../types/workbench";
import { Chip } from "./Primitives";

const NODE_WIDTH = 86;
const HOP_GAP = 14;
const NODE_HEIGHT = 46;
const MAX_HOPS = 12;
const MAX_LABEL_LENGTH = 48;

function abbreviate(value: string, limit: number): string {
  let result = "";
  let length = 0;
  for (const char of value) {
    if (++length === limit) {
      return result.length + char.length < value.length ? `${result}…` : value;
    }
    result += char;
  }
  return result;
}

export function DelegationTreeGraph({ delegation }: { delegation?: DelegationAttribution }) {
  if (!delegation?.chain.length) return null;

  const { chain, acting_agent, sub, depth, root_jti, leaf_jti, inherited_taint } = delegation;
  const hops = chain.slice(0, MAX_HOPS).map((agent) => abbreviate(agent, MAX_LABEL_LENGTH));
  const omitted = chain.length - hops.length;
  const width = hops.length * (NODE_WIDTH + HOP_GAP) - HOP_GAP + 2;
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
          aria-label={`${hops.map((agent, index) => `DT_${index} ${agent}`).join(" → ")}.${omitted ? ` +${omitted} omitted.` : ""} Acting agent ${abbreviate(acting_agent, MAX_LABEL_LENGTH)}.`}
        >
          {hops.map((agent, index) => {
            const x = 1 + index * (NODE_WIDTH + HOP_GAP);
            const active = index === chain.length - 1 && chain[index] === acting_agent;
            return (
              <g key={index} transform={`translate(${x} 1)`}>
                <title>{active ? `${agent} · acting agent` : agent}</title>
                {index > 0 && (
                  <path d={`M ${-HOP_GAP} 23 H -3 M -7 19 L -3 23 L -7 27`} fill="none" stroke="var(--muted)" />
                )}
                <rect
                  width={NODE_WIDTH}
                  height={NODE_HEIGHT}
                  rx={6}
                  fill={active ? "var(--bg-selected)" : "var(--bg-panel)"}
                  stroke={active ? "var(--active)" : "var(--border)"}
                />
                <text x={8} y={17} fill={active ? "var(--active)" : "var(--muted)"} fontSize={9}>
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
        {omitted > 0 && <Chip>+{omitted} omitted</Chip>}
        <Chip title={abbreviate(sub, MAX_LABEL_LENGTH)}>sub {abbreviate(sub, 22)}</Chip>
        <Chip>depth {depth}</Chip>
        <Chip title={abbreviate(root_jti, MAX_LABEL_LENGTH)}>root_jti {abbreviate(root_jti, 12)}</Chip>
        <Chip title={abbreviate(leaf_jti, MAX_LABEL_LENGTH)}>leaf_jti {abbreviate(leaf_jti, 12)}</Chip>
        <Chip tone={inherited_taint ? "warn" : ""}>{inherited_taint ? "taint inherited" : "clean"}</Chip>
      </div>
    </section>
  );
}
