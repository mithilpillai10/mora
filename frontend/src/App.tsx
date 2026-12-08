import { useCallback, useEffect, useRef, useState } from "react";
import { apiFetch, registerAuthPrompter, useEventStream } from "./api/client";
import { Layout } from "./components/Layout";
import type {
  ConnectionStatus,
  EventFrame,
  HealthResponse,
  LedgerResponse,
  PolicyMode,
  PolicyModeResponse,
  PolicyResponse,
  ScenarioSummary,
  WorkspaceId,
} from "./types/api";
import { AttackLabWorkspace } from "./workspaces/AttackLabWorkspace";
import { InterceptorWorkspace } from "./workspaces/InterceptorWorkspace";
import type { StreamControls } from "./workspaces/InterceptorWorkspace";
import { LedgerWorkspace } from "./workspaces/LedgerWorkspace";
import { ManifestWorkspace } from "./workspaces/ManifestWorkspace";

const WORKSPACES: WorkspaceId[] = ["stream", "lab", "trifecta", "ledger"];

function parseWorkspaceFromHash(): WorkspaceId {
  const id = window.location.hash.slice(1) as WorkspaceId;
  return WORKSPACES.includes(id) ? id : "stream";
}

export function App() {
  const [activeWorkspace, setActiveWorkspace] = useState<WorkspaceId>(() =>
    parseWorkspaceFromHash(),
  );
  const [version, setVersion] = useState<string | null>(null);
  const [currentMode, setCurrentMode] = useState<PolicyMode | undefined>(undefined);
  const [changingMode, setChangingMode] = useState(false);
  const [connected, setConnected] = useState(false);
  const [connectionStatus, setConnectionStatus] =
    useState<ConnectionStatus>("Connecting");
  const [mlStatusText, setMlStatusText] = useState("ML …");
  const [calibratedThreshold, setCalibratedThreshold] = useState<
    number | null | undefined
  >(undefined);
  const [chainStatusText, setChainStatusText] = useState("MCP08 · unchecked");
  const [scenarios, setScenarios] = useState<ScenarioSummary[]>([]);

  const [paletteOpen, setPaletteOpen] = useState(false);
  const [drawerState, setDrawerState] = useState<{
    open: boolean;
    content: unknown;
    hasValue: boolean;
  }>({ open: false, content: undefined, hasValue: false });
  const [authPromptOpen, setAuthPromptOpen] = useState(false);
  const [toastState, setToastState] = useState({
    message: "",
    visible: false,
    leaving: false,
  });
  const [launchRequest, setLaunchRequest] = useState<{
    id: string;
    nonce: number;
  } | null>(null);
  const [ledgerRefreshSignal, setLedgerRefreshSignal] = useState(0);

  const rawByWorkspaceRef = useRef<Partial<Record<WorkspaceId, unknown>>>({});
  const streamControlsRef = useRef<StreamControls | null>(null);
  const toastTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null);
  const authResolverRef = useRef<{
    resolve: (token: string) => void;
    reject: (error: Error) => void;
  } | null>(null);

  const showToast = useCallback((message: string) => {
    if (toastTimerRef.current) clearTimeout(toastTimerRef.current);
    setToastState({ message, visible: true, leaving: false });
    toastTimerRef.current = setTimeout(() => {
      setToastState((prev) => ({ ...prev, leaving: true }));
      toastTimerRef.current = setTimeout(() => {
        setToastState((prev) => ({ ...prev, visible: false }));
      }, 140);
    }, 4500);
  }, []);

  const rememberRaw = useCallback((workspace: WorkspaceId, value: unknown) => {
    rawByWorkspaceRef.current[workspace] = value;
  }, []);

  const selectWorkspace = useCallback((id: WorkspaceId) => {
    if (window.location.hash !== `#${id}`) {
      window.location.hash = `#${id}`;
    }
    setActiveWorkspace(id);
    window.scrollTo(0, 0);
  }, []);

  const openDrawer = useCallback(
    (value?: unknown) => {
      const ws = parseWorkspaceFromHash();
      if (value !== undefined) {
        rememberRaw(ws, value);
      }
      const stored = rawByWorkspaceRef.current[ws];
      setDrawerState({
        open: true,
        content: stored,
        hasValue: stored !== undefined,
      });
    },
    [rememberRaw],
  );

  const closeDrawer = useCallback(() => {
    setDrawerState((prev) => ({ ...prev, open: false }));
  }, []);

  const setMode = useCallback(
    async (mode: PolicyMode) => {
      if (!currentMode || changingMode || currentMode === mode) return;
      setChangingMode(true);
      try {
        const res = await apiFetch<PolicyModeResponse>("/policy/mode", {
          method: "POST",
          body: { mode },
        });
        setCurrentMode(res.mode);
        if (window.location.hash === "#ledger") {
          setLedgerRefreshSignal((n) => n + 1);
        }
        showToast(`Gateway mode · ${res.mode}`);
      } catch (error) {
        showToast(error instanceof Error ? error.message : String(error));
      } finally {
        setChangingMode(false);
      }
    },
    [changingMode, currentMode, showToast],
  );

  const launchScenario = useCallback(
    (scenarioId: string) => {
      selectWorkspace("lab");
      setLaunchRequest((prev) => ({
        id: scenarioId,
        nonce: (prev?.nonce ?? 0) + 1,
      }));
    },
    [selectWorkspace],
  );

  const registerStreamControls = useCallback((controls: StreamControls) => {
    streamControlsRef.current = controls;
  }, []);

  useEffect(() => {
    return registerAuthPrompter(
      () =>
        new Promise<string>((resolve, reject) => {
          authResolverRef.current = { resolve, reject };
          setAuthPromptOpen(true);
        }),
    );
  }, []);

  const handleAuthSubmit = useCallback((token: string) => {
    setAuthPromptOpen(false);
    const pending = authResolverRef.current;
    authResolverRef.current = null;
    pending?.resolve(token);
  }, []);

  const handleAuthCancel = useCallback(() => {
    setAuthPromptOpen(false);
    const pending = authResolverRef.current;
    authResolverRef.current = null;
    pending?.reject(new Error("Gateway authentication required."));
  }, []);

  useEffect(() => {
    const syncFromHash = () => {
      const id = window.location.hash.slice(1) as WorkspaceId;
      if (WORKSPACES.includes(id)) {
        setActiveWorkspace(id);
      } else {
        window.history.replaceState(null, "", "#stream");
        setActiveWorkspace("stream");
      }
      window.scrollTo(0, 0);
    };

    syncFromHash();
    window.addEventListener("hashchange", syncFromHash);
    return () => window.removeEventListener("hashchange", syncFromHash);
  }, []);

  useEffect(() => {
    let cancelled = false;

    async function bootstrap() {
      try {
        const healthPromise = apiFetch<HealthResponse>("/health")
          .then((health) => {
            if (!cancelled && health.version) setVersion(health.version);
          })
          .catch(() => {});

        const policy = await apiFetch<PolicyResponse>("/policy");
        if (cancelled) return;
        setCalibratedThreshold(policy.ml.calibrated_threshold);
        setCurrentMode(policy.mode);
        setMlStatusText(
          policy.ml.enabled
            ? `ML ${policy.ml.calibrated_threshold?.toFixed(6) ?? "unavailable"}`
            : "ML off",
        );
        setConnected(true);

        apiFetch<LedgerResponse>("/audit/ledger")
          .then((data) => {
            if (!cancelled) {
              setChainStatusText(
                `MCP08 · ${data.chain_status}${
                  data.checkpoint.verified ? " · anchored" : " · unanchored"
                }`,
              );
            }
          })
          .catch(() => {});

        const loadedScenarios = await apiFetch<ScenarioSummary[]>("/scenarios");
        if (!cancelled) setScenarios(loadedScenarios);
        await healthPromise;
      } catch (error) {
        if (!cancelled) {
          setConnectionStatus("Offline");
          const msg = error instanceof Error ? error.message : String(error);
          showToast(`${msg} Reload to reconnect.`);
        }
      }
    }

    void bootstrap();
    return () => {
      cancelled = true;
    };
  }, [showToast]);

  const handleStreamFrame = useCallback((frame: EventFrame) => {
    streamControlsRef.current?.receiveFrame(frame);
  }, []);

  const handleStreamOpen = useCallback(() => {
    streamControlsRef.current?.syncFrames();
  }, []);

  useEventStream({
    enabled: connected,
    onFrame: handleStreamFrame,
    onStatus: setConnectionStatus,
    onOpen: handleStreamOpen,
  });

  useEffect(() => {
    const onKeyDown = (event: KeyboardEvent) => {
      if ((event.ctrlKey || event.metaKey) && event.key.toLowerCase() === "k") {
        event.preventDefault();
        setPaletteOpen((prev) => {
          if (prev) return false;
          if (document.querySelector("dialog[open]")) return false;
          return true;
        });
        return;
      }

      const target = event.target as HTMLElement | null;
      if (
        target?.closest("input, textarea, select, [contenteditable=true]")
      ) {
        return;
      }
      if (
        !document.querySelector("dialog[open]") &&
        !event.ctrlKey &&
        !event.metaKey &&
        !event.altKey
      ) {
        if (/^[1-4]$/.test(event.key)) {
          const next = WORKSPACES[Number(event.key) - 1];
          if (next) selectWorkspace(next);
        }
        if (
          activeWorkspace === "stream" &&
          ["j", "k", "/"].includes(event.key)
        ) {
          event.preventDefault();
          if (event.key === "/") {
            streamControlsRef.current?.focusFilter();
          } else {
            streamControlsRef.current?.moveFrame(event.key === "j" ? 1 : -1);
          }
        }
      }
    };

    document.addEventListener("keydown", onKeyDown);
    return () => document.removeEventListener("keydown", onKeyDown);
  }, [activeWorkspace, selectWorkspace]);

  return (
    <Layout
      activeWorkspace={activeWorkspace}
      onSelectWorkspace={selectWorkspace}
      version={version}
      currentMode={currentMode}
      changingMode={changingMode}
      onSetMode={(mode) => void setMode(mode)}
      connectionStatus={connectionStatus}
      mlStatusText={mlStatusText}
      chainStatusText={chainStatusText}
      scenarios={scenarios}
      onLaunchScenario={launchScenario}
      drawerState={drawerState}
      onOpenDrawer={openDrawer}
      onCloseDrawer={closeDrawer}
      paletteOpen={paletteOpen}
      onTogglePalette={() =>
        setPaletteOpen((prev) => {
          if (prev) return false;
          if (document.querySelector("dialog[open]")) return false;
          return true;
        })
      }
      onClosePalette={() => setPaletteOpen(false)}
      authPrompt={{ open: authPromptOpen }}
      onSubmitAuth={handleAuthSubmit}
      onCancelAuth={handleAuthCancel}
      toast={toastState}
    >
      <InterceptorWorkspace
        hidden={activeWorkspace !== "stream"}
        calibratedThreshold={calibratedThreshold}
        onRememberRaw={rememberRaw}
        onOpenDrawer={openDrawer}
        onToast={showToast}
        onSelectWorkspace={selectWorkspace}
        registerStreamControls={registerStreamControls}
      />
      <AttackLabWorkspace
        hidden={activeWorkspace !== "lab"}
        active={activeWorkspace === "lab"}
        connected={connected}
        onRememberRaw={rememberRaw}
        onOpenDrawer={openDrawer}
        onToast={showToast}
        launchRequest={launchRequest}
      />
      <ManifestWorkspace
        hidden={activeWorkspace !== "trifecta"}
        active={activeWorkspace === "trifecta"}
        connected={connected}
        onRememberRaw={rememberRaw}
        onOpenDrawer={openDrawer}
        onToast={showToast}
      />
      <LedgerWorkspace
        hidden={activeWorkspace !== "ledger"}
        active={activeWorkspace === "ledger"}
        connected={connected}
        refreshSignal={ledgerRefreshSignal}
        onRememberRaw={rememberRaw}
        onOpenDrawer={openDrawer}
        onToast={showToast}
        onChainStatusChange={setChainStatusText}
      />
    </Layout>
  );
}
export default App;
