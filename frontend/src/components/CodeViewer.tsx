import { useMemo } from "react";

type Language = "json" | "toml" | "text";
type TokenKind = "key" | "string" | "number" | "literal" | "comment" | "plain";

interface CodeViewerProps {
  text: string;
  label: string;
  language?: Language | "auto";
  id?: string;
  match?: { value: string; tone: "warn" | "bad" };
}

const JSON_TOKENS = /"(?:[^"\\]|\\.)*"|-?\d+(?:\.\d+)?(?:[eE][-+]?\d+)?|\b(?:true|false|null)\b/g;
const TOML_TOKENS = /#.*$|"(?:[^"\\]|\\.)*"|'[^']*'|^\s*\[{1,2}[^\]]+\]{1,2}|[\w.-]+(?=\s*=)|[-+]?\d[\w.+:-]*|\b(?:true|false)\b/g;

function tokenKind(token: string, next: string, language: Language): TokenKind {
  if (language === "toml" && token.startsWith("#")) return "comment";
  if (token.trimStart().startsWith("[") || /^\s*[:=]/.test(next)) return "key";
  if (token.startsWith('"') || token.startsWith("'")) return "string";
  if (/^[-+]?\d/.test(token)) return "number";
  return "literal";
}

function tokenize(line: string, language: Language) {
  const tokens: Array<{ value: string; kind: TokenKind; start: number }> = [];
  let offset = 0;
  if (language !== "text") {
    const pattern = language === "json" ? JSON_TOKENS : TOML_TOKENS;
    for (const { 0: value, index } of line.matchAll(pattern)) {
      if (index > offset) tokens.push({ value: line.slice(offset, index), kind: "plain", start: offset });
      offset = index + value.length;
      tokens.push({ value, kind: tokenKind(value, line.slice(offset), language), start: index });
    }
  }
  if (offset < line.length) tokens.push({ value: line.slice(offset), kind: "plain", start: offset });
  return tokens;
}

export function CodeViewer({ text, label, language = "text", id, match }: CodeViewerProps) {
  const syntax = language === "auto" ? (/^\s*[\[{]/.test(text) ? "json" : "text") : language;
  const lines = useMemo(() => text.split(/\r\n?|\n/).map((line) => tokenize(line, syntax)), [text, syntax]);
  const needle = match && syntax === "json" ? JSON.stringify(match.value).slice(1, -1) : match?.value;
  const gutterWidth = Math.max(2, String(lines.length).length);

  return (
    <pre id={id} className="code-viewer" role="region" aria-label={label} tabIndex={0}>
      <code>
        {lines.map((tokens, index) => (
          <span className="code-line" key={index}>
            <span className="code-gutter" aria-hidden="true">
              {String(index + 1).padStart(gutterWidth, " ")}
            </span>
            <span className="code-text">
              {tokens.map(({ value, kind, start }) => (
                <span className={`code-${kind}`} key={start}>
                  {match && needle && value.includes(needle)
                    ? value.split(needle).map((part, piece) => (
                        <span key={piece}>
                          {piece > 0 && <span className={`code-match ${match.tone}`}>{needle}</span>}
                          {part}
                        </span>
                      ))
                    : value}
                </span>
              ))}
            </span>
          </span>
        ))}
      </code>
    </pre>
  );
}
