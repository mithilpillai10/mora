export type AuditMode = "single" | "multi";

export interface ModeSnapshot<T> {
  result: T | null;
  loading: boolean;
  error: string | null;
  status: string;
}

export interface ManifestAuditState<TSingle, TMulti> {
  mode: AuditMode;
  single: ModeSnapshot<TSingle>;
  multi: ModeSnapshot<TMulti>;
}

export interface ManifestAuditCoordinatorOptions<TSingle, TMulti> {
  initialMode?: AuditMode;
  onRememberRaw: (value: TSingle | TMulti | undefined) => void;
  onChange?: (state: ManifestAuditState<TSingle, TMulti>) => void;
}

export interface RunAuditMessages {
  loading: string;
  done: string;
  failed?: (message: string) => string;
}

function emptyMode<T>(): ModeSnapshot<T> {
  return { result: null, loading: false, error: null, status: "" };
}

export function createManifestAuditCoordinator<TSingle, TMulti>(
  options: ManifestAuditCoordinatorOptions<TSingle, TMulti>,
) {
  let mode: AuditMode = options.initialMode ?? "single";
  const revisions: Record<AuditMode, number> = { single: 0, multi: 0 };
  const modes: { single: ModeSnapshot<TSingle>; multi: ModeSnapshot<TMulti> } = {
    single: emptyMode<TSingle>(),
    multi: emptyMode<TMulti>(),
  };

  function snapshot(): ManifestAuditState<TSingle, TMulti> {
    return {
      mode,
      single: { ...modes.single },
      multi: { ...modes.multi },
    };
  }

  function syncDrawerIfActive(targetMode: AuditMode): void {
    if (mode !== targetMode) return;
    const current = modes[targetMode].result;
    options.onRememberRaw(current ?? undefined);
  }

  function emit(): void {
    options.onChange?.(snapshot());
  }

  function switchMode(nextMode: AuditMode): void {
    mode = nextMode;
    syncDrawerIfActive(nextMode);
    emit();
  }

  function invalidate(targetMode: AuditMode): number {
    const ticket = ++revisions[targetMode];
    modes[targetMode] = emptyMode();
    syncDrawerIfActive(targetMode);
    emit();
    return ticket;
  }

  function setError(targetMode: AuditMode, error: string, status: string): void {
    invalidate(targetMode);
    modes[targetMode] = { result: null, loading: false, error, status };
    syncDrawerIfActive(targetMode);
    emit();
  }

  async function runAudit<T extends TSingle | TMulti>(
    targetMode: AuditMode,
    execute: () => Promise<T>,
    messages: RunAuditMessages,
  ): Promise<{ stale: boolean; ok: boolean; result?: T; error?: string }> {
    const ticket = invalidate(targetMode);
    modes[targetMode] = {
      result: null,
      loading: true,
      error: null,
      status: messages.loading,
    };
    emit();
    try {
      const report = await execute();
      if (revisions[targetMode] !== ticket) {
        return { stale: true, ok: false };
      }
      if (targetMode === "single") {
        modes.single = {
          result: report as TSingle,
          loading: false,
          error: null,
          status: messages.done,
        };
      } else {
        modes.multi = {
          result: report as TMulti,
          loading: false,
          error: null,
          status: messages.done,
        };
      }
      syncDrawerIfActive(targetMode);
      emit();
      return { stale: false, ok: true, result: report };
    } catch (error) {
      if (revisions[targetMode] !== ticket) {
        return { stale: true, ok: false };
      }
      const message = error instanceof Error ? error.message : String(error);
      const status = messages.failed ? messages.failed(message) : message;
      modes[targetMode] = {
        result: null,
        loading: false,
        error: message,
        status,
      };
      syncDrawerIfActive(targetMode);
      emit();
      return { stale: false, ok: false, error: message };
    }
  }

  function activeResult(): TSingle | TMulti | undefined {
    return modes[mode].result ?? undefined;
  }

  function openExplicitDrawer(
    openDrawer: (value: TSingle | TMulti | undefined) => void,
  ): void {
    const current = activeResult();
    options.onRememberRaw(current);
    openDrawer(current);
  }

  return {
    getState: snapshot,
    switchMode,
    invalidate,
    setError,
    runAudit,
    activeResult,
    openExplicitDrawer,
  };
}
