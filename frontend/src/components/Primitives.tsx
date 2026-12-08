import { Fragment } from "react";
import type { ReactNode } from "react";

export function Chip({
  children,
  tone = "",
  title,
}: {
  children: ReactNode;
  tone?: string;
  title?: string;
}) {
  return (
    <span className={tone ? `chip ${tone}` : "chip"} title={title}>
      {children}
    </span>
  );
}

export type FactEntry = [string, ReactNode];

export function Facts({ entries }: { entries: FactEntry[] }) {
  return (
    <dl className="kv">
      {entries.map(([key, value]) => (
        <Fragment key={key}>
          <dt>{key}</dt>
          <dd className="mono">{value ?? "—"}</dd>
        </Fragment>
      ))}
    </dl>
  );
}
