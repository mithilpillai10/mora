import { useEffect, useRef, useState } from "react";
import type { FormEvent, KeyboardEvent, ReactNode } from "react";
import type {
  ConnectionStatus,
  PolicyMode,
  ScenarioSummary,
  WorkspaceId,
} from "../types/api";
import { pretty } from "../utils/workbench";
import { CodeViewer } from "./CodeViewer";

interface NavItem {
  id: WorkspaceId;
  label: string;
  path: string;
}

const NAV_ITEMS: NavItem[] = [
  { id: "stream", label: "Interceptor", path: "M2 9h4l2-5 3 10 2-5h3" },
  { id: "lab", label: "Attack Lab", path: "M6 2h6 M8 2v5l-5 8h12l-5-8V2" },
  { id: "trifecta", label: "Manifest Audit", path: "M2 3h5v5H2z M11 3h5v5h-5z M7 11h5v5H7z" },
  { id: "ledger", label: "Ledger & Policy", path: "M4 2h10v14H4z M6 6h6 M6 9h6 M6 12h4" },
];

const NAV_SECTIONS = [
  { label: "Proxy", items: NAV_ITEMS.slice(0, 2) },
  { label: "Audit", items: NAV_ITEMS.slice(2) },
];

export interface LayoutProps {
  activeWorkspace: WorkspaceId;
  onSelectWorkspace: (id: WorkspaceId) => void;
  version: string | null;
  currentMode: PolicyMode | undefined;
  changingMode: boolean;
  onSetMode: (mode: PolicyMode) => void;
  connectionStatus: ConnectionStatus;
  mlStatusText: string;
  chainStatusText: string;
  scenarios: ScenarioSummary[];
  onLaunchScenario: (scenarioId: string) => void;
  drawerState: { open: boolean; content: unknown; hasValue: boolean };
  onOpenDrawer: (value?: unknown) => void;
  onCloseDrawer: () => void;
  paletteOpen: boolean;
  onTogglePalette: () => void;
  onClosePalette: () => void;
  authPrompt: { open: boolean };
  onSubmitAuth: (token: string) => void;
  onCancelAuth: () => void;
  toast: { message: string; visible: boolean; leaving: boolean };
  children: ReactNode;
}

interface CommandEntry {
  key: string;
  label: string;
  action: () => void;
}

export function Layout({
  activeWorkspace,
  onSelectWorkspace,
  version,
  currentMode,
  changingMode,
  onSetMode,
  connectionStatus,
  mlStatusText,
  chainStatusText,
  scenarios,
  onLaunchScenario,
  drawerState,
  onOpenDrawer,
  onCloseDrawer,
  paletteOpen,
  onTogglePalette,
  onClosePalette,
  authPrompt,
  onSubmitAuth,
  onCancelAuth,
  toast,
  children,
}: LayoutProps) {
  const paletteDialogRef = useRef<HTMLDialogElement>(null);
  const drawerDialogRef = useRef<HTMLDialogElement>(null);
  const authDialogRef = useRef<HTMLDialogElement>(null);
  const commandSearchRef = useRef<HTMLInputElement>(null);
  const commandListRef = useRef<HTMLDivElement>(null);
  const tokenInputRef = useRef<HTMLInputElement>(null);

  const [commandQuery, setCommandQuery] = useState("");
  const [tokenInput, setTokenInput] = useState("");

  useEffect(() => {
    const dialog = paletteDialogRef.current;
    if (!dialog) return;
    if (paletteOpen) {
      if (!dialog.open) {
        setCommandQuery("");
        dialog.showModal();
      }
      commandSearchRef.current?.focus();
    } else if (dialog.open) {
      dialog.close();
    }
  }, [paletteOpen]);

  useEffect(() => {
    const dialog = drawerDialogRef.current;
    if (!dialog) return;
    if (drawerState.open) {
      if (!dialog.open) dialog.showModal();
    } else if (dialog.open) {
      dialog.close();
    }
  }, [drawerState.open]);

  useEffect(() => {
    const dialog = authDialogRef.current;
    if (!dialog) return;
    if (authPrompt.open) {
      setTokenInput("");
      if (!dialog.open) dialog.showModal();
      tokenInputRef.current?.focus();
    } else if (dialog.open) {
      dialog.close();
    }
  }, [authPrompt.open]);

  const commands: CommandEntry[] = [
    ...NAV_ITEMS.map((item) => ({
      key: `nav-${item.id}`,
      label: item.label,
      action: () => onSelectWorkspace(item.id),
    })),
    ...(currentMode
      ? [
          {
            key: "mode-switch",
            label: `Switch to ${currentMode === "enforce" ? "monitor" : "enforce"} mode`,
            action: () => onSetMode(currentMode === "enforce" ? "monitor" : "enforce"),
          },
        ]
      : []),
    ...scenarios.map((scenario) => ({
      key: `scen-${scenario.id}`,
      label: `Attack Lab · ${scenario.id} · ${scenario.family}`,
      action: () => onLaunchScenario(scenario.id),
    })),
  ];

  const normalizedQuery = commandQuery.trim().toLowerCase();
  const matchingCommands = commands.filter((cmd) =>
    cmd.label.toLowerCase().includes(normalizedQuery),
  );

  const handlePaletteKeyDown = (event: KeyboardEvent<HTMLDialogElement>) => {
    const buttons = Array.from(
      commandListRef.current?.querySelectorAll<HTMLButtonElement>("button") ?? [],
    );
    if (!buttons.length) return;
    if (event.key === "Enter" && document.activeElement === commandSearchRef.current) {
      event.preventDefault();
      buttons[0].click();
    } else if (event.key === "ArrowDown" || event.key === "ArrowUp") {
      event.preventDefault();
      const index = buttons.indexOf(document.activeElement as HTMLButtonElement);
      const next =
        event.key === "ArrowDown"
          ? index + 1
          : (index < 0 ? buttons.length : index) - 1;
      buttons[(next + buttons.length) % buttons.length].focus();
    }
  };

  const handleAuthSubmit = (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    const cleaned = tokenInput.trim();
    if (!cleaned) return;
    setTokenInput("");
    onSubmitAuth(cleaned);
  };

  const drawerText = drawerState.open && drawerState.hasValue
    ? (pretty(drawerState.content) ?? "No data selected in this workspace.")
    : "No data selected in this workspace.";

  return (
    <>
      <header className="topbar">
        <div className="chrome">
          <a
            className="brand"
            href="#stream"
            aria-label="Mora Interceptor"
            onClick={(e) => {
              e.preventDefault();
              onSelectWorkspace("stream");
            }}
          >
            <span id="mark" aria-hidden="true">
              <svg viewBox="490 77 120 105" fill="none">
                <path
                  className="brand-arch"
                  d="M500 175 V112 A25 25 0 0 1 550 112 V148"
                  stroke="#F1F5F9"
                  strokeWidth={10}
                />
                <path
                  className="brand-arch"
                  d="M550 112 A25 25 0 0 1 600 112 V175"
                  stroke="#F1F5F9"
                  strokeWidth={10}
                />
                <circle
                  className="brand-held-dot"
                  cx={550}
                  cy={170}
                  r={8}
                  fill="#E2E8F0"
                />
              </svg>
            </span>
            <span>Mora</span>
            <small>{version ? `v${version}` : "…"}</small>
          </a>

          <nav aria-label="Workspaces">
            {NAV_SECTIONS.map(({ label, items }) => (
              <div className="nav-section" role="group" aria-label={label} key={label}>
                <span className="nav-label" aria-hidden="true">{label}</span>
                {items.map((item) => (
                  <a
                    key={item.id}
                    href={`#${item.id}`}
                    title={item.label}
                    aria-label={item.label}
                    aria-current={activeWorkspace === item.id ? "page" : undefined}
                    onClick={(e) => {
                      e.preventDefault();
                      onSelectWorkspace(item.id);
                    }}
                  >
                    <svg aria-hidden="true" viewBox="0 0 18 18">
                      <path d={item.path} />
                    </svg>
                    <span>{item.label}</span>
                  </a>
                ))}
              </div>
            ))}
          </nav>

          <div className="sidebar-tools">
            <span className="nav-label" aria-hidden="true">System</span>
            <div
              className="segments"
              aria-label="Enforcement mode"
              role="group"
            >
              {(["enforce", "monitor"] as PolicyMode[]).map((mode) => (
                <button
                  key={mode}
                  type="button"
                  data-mode={mode}
                  aria-pressed={currentMode === mode ? "true" : "false"}
                  disabled={!currentMode || changingMode}
                  onClick={() => onSetMode(mode)}
                >
                  {mode === "enforce" ? "Enforce" : "Monitor"}
                </button>
              ))}
            </div>
            <button
              id="commands"
              type="button"
              aria-label="Open command palette"
              aria-keyshortcuts="Control+k Meta+k"
              onClick={onTogglePalette}
            >
              <kbd>Ctrl+K</kbd>
            </button>
          </div>
        </div>
      </header>

      <main>{children}</main>

      <footer className="statusbar">
        <span className="runtime" title="Gateway connection and ML status">
          <span
            className={`signal ${connectionStatus === "Live" ? "good" : "warn"}`}
            id="signal"
          />
          <span id="connection">{connectionStatus}</span>{" "}
          <span aria-hidden="true">·</span>{" "}
          <span id="ml-status">{mlStatusText}</span>
        </span>
        <span id="mode-status">{currentMode || "Mode pending"}</span>
        <a
          href="#ledger"
          id="chain-status"
          onClick={(e) => {
            e.preventDefault();
            onSelectWorkspace("ledger");
          }}
        >
          {chainStatusText}
        </a>
        <span className="hints">j/k navigate · / filter · Ctrl+K commands</span>
        <button
          id="open-drawer"
          type="button"
          aria-label="Open raw JSON Dev Drawer"
          onClick={() => onOpenDrawer()}
        >
          {"{ }"}
        </button>
      </footer>

      <dialog
        ref={paletteDialogRef}
        id="palette"
        aria-labelledby="palette-title"
        onClose={onClosePalette}
        onKeyDown={handlePaletteKeyDown}
      >
        <div className="card-head">
          <h2 id="palette-title">Command palette</h2>
          <button type="button" data-close onClick={onClosePalette}>
            Close
          </button>
        </div>
        <input
          ref={commandSearchRef}
          id="command-search"
          type="search"
          aria-label="Search workspaces, modes and scenarios"
          placeholder="Search workspaces, modes and scenarios"
          value={commandQuery}
          onChange={(e) => setCommandQuery(e.target.value)}
        />
        <div ref={commandListRef} id="command-list">
          {matchingCommands.length ? (
            matchingCommands.map((cmd) => (
              <button
                key={cmd.key}
                type="button"
                onClick={() => {
                  onClosePalette();
                  cmd.action();
                }}
              >
                {cmd.label}
              </button>
            ))
          ) : (
            <p>No matching commands.</p>
          )}
        </div>
      </dialog>

      <dialog
        ref={drawerDialogRef}
        id="drawer"
        aria-labelledby="drawer-title"
        onClose={onCloseDrawer}
      >
        <div className="card-head">
          <h2 id="drawer-title">Raw JSON Dev Drawer</h2>
          <button type="button" data-close onClick={onCloseDrawer}>
            Close
          </button>
        </div>
        <CodeViewer id="raw" text={drawerText} language={drawerState.hasValue ? "json" : "text"} label="Raw JSON" />
      </dialog>

      <dialog
        ref={authDialogRef}
        id="auth"
        aria-labelledby="auth-title"
        onCancel={(e) => {
          e.preventDefault();
          onCancelAuth();
        }}
      >
        <form className="stack" onSubmit={handleAuthSubmit}>
          <h2 id="auth-title">Connect to the gateway</h2>
          <label>
            Bearer token
            <input
              ref={tokenInputRef}
              id="token"
              type="password"
              autoComplete="off"
              required
              value={tokenInput}
              onChange={(e) => setTokenInput(e.target.value)}
            />
          </label>
          <div className="actions">
            <button className="primary" type="submit" value="connect">
              Connect
            </button>
            <button type="button" value="cancel" onClick={onCancelAuth}>
              Cancel
            </button>
          </div>
        </form>
      </dialog>

      <div
        id="toast"
        role="status"
        className={toast.leaving ? "leaving" : undefined}
        hidden={!toast.visible}
      >
        {toast.message}
      </div>
    </>
  );
}
