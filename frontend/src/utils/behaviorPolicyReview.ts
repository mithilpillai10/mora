import type {
  BehaviorPolicyDoc,
  BehaviorPolicyValidateResponse,
  CandidatePolicyPayload,
  PolicyDiagnostic,
  ReviewedPolicyArtifact,
} from "../types/api";
import type { BehaviorToolRole } from "../types/workbench";

export type PolicyEditorFormat = "json" | "toml";
export type PolicyEditorMode = "structured" | "raw";

export const MAX_BEHAVIOR_POLICY_BYTES = 256 * 1024;

const textEncoder = new TextEncoder();

export function utf8ByteLength(text: string): number {
  return textEncoder.encode(text).byteLength;
}

export interface BehaviorPolicyReviewState {
  /** Monotonic snapshot identifier incremented on every policy edit, mode change, or reset. */
  revision: number;
  /** True when a candidate policy or raw buffer is active for review. */
  initialized: boolean;
  /** True only while the active draft matches the unmodified generated candidate. */
  isUnmodifiedCandidate: boolean;
  /** Immutable original candidate metadata from manifest audit (distinct from edited draft). */
  candidateMeta: CandidatePolicyPayload | null;
  /** Structured editable policy document (updated only from candidate load, edits, or validated raw conversions). */
  draftDoc: BehaviorPolicyDoc | null;
  /** Current editor mode ("structured" | "raw"). */
  editorMode: PolicyEditorMode;
  /** Mirrored boolean for convenience (`editorMode === "raw"`). */
  rawMode: boolean;
  rawFormat: PolicyEditorFormat;
  rawText: string;
  /** Exact serialized payload sent to Python /policy/behavior/validate. */
  activeContent: string;
  activeFormat: PolicyEditorFormat;
  /** Reviewer metadata & explicit acknowledgement (single source of truth). */
  reviewerLabel: string;
  reviewNotes: string;
  ackChecked: boolean;
  /** Validation / transition / confirmation lifecycle flags. */
  validating: boolean;
  confirming: boolean;
  transitioning: boolean;
  transitionError: string | null;
  validation: BehaviorPolicyValidateResponse | null;
  validationRevision: number | null;
  validationError: string | null;
  /** Explicitly confirmed reviewed artifact bound to current revision, digest, and review metadata. */
  confirmedArtifact: ReviewedPolicyArtifact | null;
  confirmedRevision: number | null;
  confirmedPolicyDigest: string | null;
  confirmedReviewedBy: string | null;
  confirmedNotes: string | null;
  /** Confirmation-specific error/diagnostics (kept separate from the editable draft preview). */
  confirmError: string | null;
  confirmDiagnostics: PolicyDiagnostic[];
}

export function emptyReviewState(): BehaviorPolicyReviewState {
  return {
    revision: 0,
    initialized: false,
    isUnmodifiedCandidate: false,
    candidateMeta: null,
    draftDoc: null,
    editorMode: "structured",
    rawMode: false,
    rawFormat: "toml",
    rawText: "",
    activeContent: "",
    activeFormat: "json",
    reviewerLabel: "",
    reviewNotes: "",
    ackChecked: false,
    validating: false,
    confirming: false,
    transitioning: false,
    transitionError: null,
    validation: null,
    validationRevision: null,
    validationError: null,
    confirmedArtifact: null,
    confirmedRevision: null,
    confirmedPolicyDigest: null,
    confirmedReviewedBy: null,
    confirmedNotes: null,
    confirmError: null,
    confirmDiagnostics: [],
  };
}

function cloneDoc(doc: BehaviorPolicyDoc): BehaviorPolicyDoc {
  return JSON.parse(JSON.stringify(doc)) as BehaviorPolicyDoc;
}

function stripToCandidate(doc: BehaviorPolicyDoc): BehaviorPolicyDoc {
  const cloned = cloneDoc(doc);
  cloned.state = "candidate";
  delete cloned.review;
  return cloned;
}

/** Compact JSON avoids whitespace inflation past the 256 KiB backend policy cap. */
function serializeCompactJson(doc: BehaviorPolicyDoc): string {
  return JSON.stringify(doc);
}

/** Use indented JSON for Raw JSON display only when it fits within 256 KiB UTF-8. */
function serializeForRawJson(doc: BehaviorPolicyDoc): string {
  const pretty = JSON.stringify(doc, null, 2);
  if (utf8ByteLength(pretty) <= MAX_BEHAVIOR_POLICY_BYTES) {
    return pretty;
  }
  return serializeCompactJson(doc);
}

function hasCurrentValidPreview(state: BehaviorPolicyReviewState): boolean {
  return Boolean(
    state.validation &&
      state.validation.valid &&
      state.validation.normalized &&
      state.validationRevision === state.revision,
  );
}

export type ValidateExecutor = (payload: {
  format: PolicyEditorFormat;
  content: string;
  source_free_draft?: true;
}) => Promise<BehaviorPolicyValidateResponse>;

function draftValidationOptions(doc: BehaviorPolicyDoc | null): { source_free_draft?: true } {
  return doc && !doc.source ? { source_free_draft: true } : {};
}

export function behaviorPolicyStartupCommands(
  artifact: ReviewedPolicyArtifact, filename: string, preferAggregate: boolean,
): string {
  const serverIds = artifact.json.servers.map((server) => server.server_id);
  const flags = `--behavior-policy ${filename}`;
  const pin = `--behavior-policy-sha256 ${artifact.artifact_sha256}`;
  if (preferAggregate || serverIds.length > 1) {
    const config = "--aggregator aggregator.toml --policy policy.toml";
    return `mora validate-policy ${flags} ${config} --json\nmora ${config} --dedicated-workflow ${flags} ${pin}`;
  }
  const scope = `--server-id ${serverIds[0]}`;
  return `mora validate-policy ${flags} ${scope} --policy policy.toml --json\nmora --policy policy.toml ${flags} ${scope} ${pin}`;
}

/**
 * Pure coordinator for the behavioral policy review lifecycle.
 *
 * It performs ZERO policy parsing, validation, digest computation, or TOML
 * generation. Python (/policy/behavior/validate) remains strictly authoritative.
 */
export function createBehaviorPolicyReviewCoordinator(options?: {
  onChange?: (state: BehaviorPolicyReviewState) => void;
}) {
  let state: BehaviorPolicyReviewState = emptyReviewState();
  let requestSeq = 0;
  let confirmSeq = 0;

  function emit(): void {
    options?.onChange?.(snapshot());
  }

  function snapshot(): BehaviorPolicyReviewState {
    return { ...state };
  }

  function clearedConfirmationFields(): Partial<BehaviorPolicyReviewState> {
    return {
      ackChecked: false,
      confirming: false,
      confirmedArtifact: null,
      confirmedRevision: null,
      confirmedPolicyDigest: null,
      confirmedReviewedBy: null,
      confirmedNotes: null,
      confirmError: null,
      confirmDiagnostics: [],
    };
  }

  function clearedValidationAndConfirmation(
    nextRevision: number,
  ): Partial<BehaviorPolicyReviewState> {
    return {
      revision: nextRevision,
      validating: false,
      transitioning: false,
      transitionError: null,
      validation: null,
      validationRevision: null,
      validationError: null,
      ...clearedConfirmationFields(),
    };
  }

  function reset(): void {
    requestSeq += 1;
    confirmSeq += 1;
    state = {
      ...emptyReviewState(),
      revision: state.revision + 1,
    };
    emit();
  }

  function loadCandidate(candidate: CandidatePolicyPayload | null | undefined): void {
    requestSeq += 1;
    confirmSeq += 1;
    const nextRev = state.revision + 1;
    if (!candidate || !candidate.available || !candidate.json) {
      state = {
        ...emptyReviewState(),
        revision: nextRev,
        candidateMeta: candidate ?? null,
      };
      emit();
      return;
    }
    const draft = stripToCandidate(candidate.json);
    const activeContent = serializeCompactJson(draft);
    state = {
      ...emptyReviewState(),
      revision: nextRev,
      initialized: true,
      isUnmodifiedCandidate: true,
      candidateMeta: candidate,
      draftDoc: draft,
      editorMode: "structured",
      rawMode: false,
      rawFormat: "toml",
      rawText: candidate.toml ?? "",
      activeContent,
      activeFormat: "json",
    };
    emit();
  }

  function updateDraft(updater: (doc: BehaviorPolicyDoc) => BehaviorPolicyDoc): void {
    if (!state.draftDoc || state.editorMode !== "structured") return;
    requestSeq += 1;
    confirmSeq += 1;
    const nextDoc = stripToCandidate(updater(cloneDoc(state.draftDoc)));
    const nextContent = serializeCompactJson(nextDoc);
    state = {
      ...state,
      ...clearedValidationAndConfirmation(state.revision + 1),
      isUnmodifiedCandidate: false,
      draftDoc: nextDoc,
      editorMode: "structured",
      rawMode: false,
      activeFormat: "json",
      activeContent: nextContent,
    };
    emit();
  }

  function toggleToolRole(serverId: string, nativeName: string, role: BehaviorToolRole): void {
    updateDraft((doc) => {
      const server = doc.servers.find((s) => s.server_id === serverId);
      const tool = server?.tools[nativeName];
      if (!server || !tool) return doc;
      const next = new Set(tool.roles);
      if (next.has(role)) next.delete(role);
      else next.add(role);
      tool.roles = [...next].sort();
      return doc;
    });
  }

  function toggleToolBlocked(serverId: string, nativeName: string): void {
    updateDraft((doc) => {
      const server = doc.servers.find((s) => s.server_id === serverId);
      const tool = server?.tools[nativeName];
      if (!server || !tool) return doc;
      tool.blocked = !tool.blocked;
      return doc;
    });
  }

  function setRawText(text: string): void {
    requestSeq += 1;
    confirmSeq += 1;
    state = {
      ...state,
      ...clearedValidationAndConfirmation(state.revision + 1),
      initialized: true,
      isUnmodifiedCandidate: false,
      editorMode: "raw",
      rawMode: true,
      rawText: text,
      activeFormat: state.rawFormat,
      activeContent: text,
    };
    emit();
  }

  /**
   * Reviewer metadata edits MUST immediately invalidate any confirmed export
   * and cancel in-flight confirmations while keeping the validated policy preview.
   */
  function setReviewerLabel(label: string): void {
    if (label === state.reviewerLabel) return;
    confirmSeq += 1;
    state = {
      ...state,
      ...clearedConfirmationFields(),
      reviewerLabel: label,
    };
    emit();
  }

  function setReviewNotes(notes: string): void {
    if (notes === state.reviewNotes) return;
    confirmSeq += 1;
    state = {
      ...state,
      ...clearedConfirmationFields(),
      reviewNotes: notes,
    };
    emit();
  }

  function setAckChecked(checked: boolean): void {
    if (checked === state.ackChecked) return;
    if (!checked) {
      confirmSeq += 1;
      state = {
        ...state,
        ...clearedConfirmationFields(),
        ackChecked: false,
      };
    } else {
      state = {
        ...state,
        ackChecked: true,
      };
    }
    emit();
  }

  function applyModeTransition(
    targetMode: PolicyEditorMode,
    targetFormat: PolicyEditorFormat,
    normalizedDoc: BehaviorPolicyDoc,
    normalizedToml: string,
    validationResp: BehaviorPolicyValidateResponse,
    nextRevision: number,
  ): void {
    const preservedDoc = cloneDoc(normalizedDoc);
    if (targetMode === "structured") {
      const activeContent = serializeCompactJson(preservedDoc);
      state = {
        ...state,
        ...clearedConfirmationFields(),
        revision: nextRevision,
        initialized: true,
        draftDoc: preservedDoc,
        editorMode: "structured",
        rawMode: false,
        activeFormat: "json",
        activeContent,
        validating: false,
        transitioning: false,
        transitionError: null,
        validation: validationResp,
        validationRevision: nextRevision,
        validationError: null,
      };
      return;
    }

    const nextRawText =
      targetFormat === "toml"
        ? normalizedToml
        : serializeForRawJson(preservedDoc);
    state = {
      ...state,
      ...clearedConfirmationFields(),
      revision: nextRevision,
      initialized: true,
      draftDoc: preservedDoc,
      editorMode: "raw",
      rawMode: true,
      rawFormat: targetFormat,
      rawText: nextRawText,
      activeFormat: targetFormat,
      activeContent: nextRawText,
      validating: false,
      transitioning: false,
      transitionError: null,
      validation: validationResp,
      validationRevision: nextRevision,
      validationError: null,
    };
  }

  /**
   * Authoritatively switch between Structured, Raw TOML, and Raw JSON without
   * ever silently reverting edits or dropping advanced fields.
   *
   * When the current buffer is empty (e.g., opening the raw validator after a
   * candidate-generation failure), switches directly without losing text.
   * Otherwise converts through the Python backend when not already validated
   * at the current snapshot revision.
   */
  async function switchEditorMode(
    targetMode: PolicyEditorMode,
    targetFormat: PolicyEditorFormat | undefined,
    executeValidate: ValidateExecutor,
  ): Promise<{ stale: boolean; ok: boolean; error?: string }> {
    const resolvedFormat: PolicyEditorFormat =
      targetMode === "raw" ? (targetFormat ?? state.rawFormat) : "json";

    if (
      state.editorMode === targetMode &&
      (targetMode === "structured" || state.rawFormat === resolvedFormat)
    ) {
      return { stale: false, ok: true };
    }

    // Handle empty or whitespace-only buffers explicitly without ever restoring a prior draft.
    if (!state.activeContent.trim()) {
      if (state.editorMode === "raw") {
        if (targetMode === "structured") {
          const message =
            "Cannot switch to Structured mode from an empty or whitespace-only buffer. Enter and validate a valid policy first.";
          state = {
            ...state,
            ...clearedConfirmationFields(),
            transitioning: false,
            transitionError: message,
            validation: null,
            validationRevision: null,
            validationError: null,
          };
          emit();
          return { stale: false, ok: false, error: message };
        }
        // Raw TOML <-> Raw JSON on an empty/whitespace buffer: preserve exact buffer verbatim.
        requestSeq += 1;
        confirmSeq += 1;
        state = {
          ...state,
          ...clearedValidationAndConfirmation(state.revision + 1),
          initialized: true,
          editorMode: "raw",
          rawMode: true,
          rawFormat: resolvedFormat,
          rawText: state.rawText,
          activeFormat: resolvedFormat,
          activeContent: state.rawText,
        };
        emit();
        return { stale: false, ok: true };
      }

      // Opening the initially empty raw validator (e.g., after candidate-generation failure).
      if (targetMode === "structured") {
        return {
          stale: false,
          ok: false,
          error: "Enter and validate a valid policy before switching to Structured mode.",
        };
      }
      requestSeq += 1;
      confirmSeq += 1;
      state = {
        ...state,
        ...clearedValidationAndConfirmation(state.revision + 1),
        initialized: true,
        editorMode: "raw",
        rawMode: true,
        rawFormat: resolvedFormat,
        rawText: "",
        activeFormat: resolvedFormat,
        activeContent: "",
      };
      emit();
      return { stale: false, ok: true };
    }

    // Reuse authoritative normalized representation if already valid at this exact revision.
    if (hasCurrentValidPreview(state) && state.validation?.normalized) {
      requestSeq += 1;
      confirmSeq += 1;
      applyModeTransition(
        targetMode,
        resolvedFormat,
        state.validation.normalized.json,
        state.validation.normalized.toml,
        state.validation,
        state.revision + 1,
      );
      emit();
      return { stale: false, ok: true };
    }

    // Otherwise validate & convert the exact current buffer via Python before switching.
    const ticket = ++requestSeq;
    confirmSeq += 1;
    const rev = state.revision;
    const format = state.activeFormat;
    const content = state.activeContent;

    state = {
      ...state,
      ...clearedConfirmationFields(),
      transitioning: true,
      validating: false,
      transitionError: null,
      validationError: null,
    };
    emit();

    try {
      const response = await executeValidate({ format, content, ...draftValidationOptions(state.draftDoc) });
      if (ticket !== requestSeq || rev !== state.revision) {
        return { stale: true, ok: false };
      }
      if (!response.valid || !response.normalized) {
        const message =
          `Cannot switch to ${targetMode === "structured" ? "Structured" : `Raw ${resolvedFormat.toUpperCase()}`} ` +
          `until the current content validates cleanly. Your edits have been preserved.`;
        state = {
          ...state,
          ...clearedConfirmationFields(),
          transitioning: false,
          transitionError: message,
          validation: response,
          validationRevision: rev,
          validationError: null,
        };
        emit();
        return { stale: false, ok: false, error: message };
      }

      applyModeTransition(
        targetMode,
        resolvedFormat,
        response.normalized.json,
        response.normalized.toml,
        response,
        state.revision + 1,
      );
      emit();
      return { stale: false, ok: true };
    } catch (error) {
      if (ticket !== requestSeq || rev !== state.revision) {
        return { stale: true, ok: false };
      }
      const errText = error instanceof Error ? error.message : String(error);
      const message =
        `Cannot switch to ${targetMode === "structured" ? "Structured" : `Raw ${resolvedFormat.toUpperCase()}`}: ` +
        `${errText}. Your edits have been preserved.`;
      state = {
        ...state,
        ...clearedConfirmationFields(),
        transitioning: false,
        transitionError: message,
        validation: null,
        validationRevision: null,
        validationError: errText,
      };
      emit();
      return { stale: false, ok: false, error: message };
    }
  }

  function invalidateConfirmation(): void {
    confirmSeq += 1;
    state = {
      ...state,
      ...clearedConfirmationFields(),
    };
    emit();
  }

  async function runValidate(
    execute: ValidateExecutor,
  ): Promise<{ stale: boolean; ok: boolean; response?: BehaviorPolicyValidateResponse }> {
    const ticket = ++requestSeq;
    confirmSeq += 1;
    const rev = state.revision;
    const format = state.activeFormat;
    const content = state.activeContent;
    if (!content.trim()) {
      state = {
        ...state,
        ...clearedConfirmationFields(),
        validating: false,
        transitioning: false,
        transitionError: null,
        validation: null,
        validationRevision: null,
        validationError: "No policy content to validate.",
      };
      emit();
      return { stale: false, ok: false };
    }
    state = {
      ...state,
      ...clearedConfirmationFields(),
      validating: true,
      transitioning: false,
      transitionError: null,
      validationError: null,
    };
    emit();
    try {
      const response = await execute({ format, content, ...draftValidationOptions(state.draftDoc) });
      if (ticket !== requestSeq || rev !== state.revision) {
        return { stale: true, ok: false };
      }
      // Keep draftDoc synced only when staying in Structured mode (raw edits remain verbatim).
      const nextDraft =
        response.valid && response.normalized?.json
          ? cloneDoc(response.normalized.json)
          : state.draftDoc;
      state = {
        ...state,
        ...clearedConfirmationFields(),
        draftDoc: nextDraft,
        validating: false,
        validation: response,
        validationRevision: rev,
        validationError: null,
      };
      emit();
      return { stale: false, ok: response.valid, response };
    } catch (error) {
      if (ticket !== requestSeq || rev !== state.revision) {
        return { stale: true, ok: false };
      }
      const message = error instanceof Error ? error.message : String(error);
      state = {
        ...state,
        ...clearedConfirmationFields(),
        validating: false,
        validation: null,
        validationRevision: null,
        validationError: message,
      };
      emit();
      return { stale: false, ok: false };
    }
  }

  function currentPreviewDigest(): string | null {
    if (
      state.validating ||
      state.confirming ||
      state.transitioning ||
      !state.validation ||
      !state.validation.valid ||
      state.validationRevision !== state.revision
    ) {
      return null;
    }
    return state.validation.policy_digest;
  }

  function canExportConfirmed(): ReviewedPolicyArtifact | null {
    if (
      state.validating ||
      state.confirming ||
      state.transitioning ||
      !state.ackChecked ||
      !state.confirmedArtifact ||
      state.confirmedRevision !== state.revision ||
      !state.confirmedPolicyDigest ||
      state.confirmedArtifact.policy_digest !== state.confirmedPolicyDigest ||
      state.confirmedArtifact.reviewed_by !== state.reviewerLabel.trim() ||
      (state.confirmedArtifact.notes ?? "") !== state.reviewNotes.trim()
    ) {
      return null;
    }
    return state.confirmedArtifact;
  }

  async function runConfirmReview(
    execute: (payload: {
      format: PolicyEditorFormat;
      content: string;
      review: {
        reviewed_by: string;
        acknowledged_policy_digest: string;
        notes?: string;
      };
    }) => Promise<BehaviorPolicyValidateResponse>,
    reviewerOverride?: string,
    notesOverride?: string,
  ): Promise<{ stale: boolean; ok: boolean; artifact?: ReviewedPolicyArtifact; error?: string }> {
    const previewDigest = currentPreviewDigest();
    if (!previewDigest) {
      return {
        stale: false,
        ok: false,
        error: "Validate the current policy snapshot before confirming review.",
      };
    }
    if (!state.ackChecked) {
      return {
        stale: false,
        ok: false,
        error: "Acknowledge the preview policy_digest before confirming.",
      };
    }
    const trimmedReviewer = (reviewerOverride ?? state.reviewerLabel).trim();
    const trimmedNotes = (notesOverride ?? state.reviewNotes).trim();
    if (!trimmedReviewer) {
      return {
        stale: false,
        ok: false,
        error: "Enter a reviewer label before confirming.",
      };
    }

    const reqTicket = ++requestSeq;
    const cTicket = ++confirmSeq;
    const rev = state.revision;
    const format = state.activeFormat;
    const content = state.activeContent;

    state = {
      ...state,
      confirming: true,
      validationError: null,
      transitionError: null,
      confirmError: null,
      confirmDiagnostics: [],
      confirmedArtifact: null,
      confirmedRevision: null,
      confirmedPolicyDigest: null,
      confirmedReviewedBy: null,
      confirmedNotes: null,
    };
    emit();

    try {
      const reviewPayload: {
        reviewed_by: string;
        acknowledged_policy_digest: string;
        notes?: string;
      } = {
        reviewed_by: trimmedReviewer,
        acknowledged_policy_digest: previewDigest,
      };
      if (trimmedNotes) reviewPayload.notes = trimmedNotes;

      const response = await execute({ format, content, review: reviewPayload, ...draftValidationOptions(state.draftDoc) });
      if (
        reqTicket !== requestSeq ||
        cTicket !== confirmSeq ||
        rev !== state.revision
      ) {
        return { stale: true, ok: false };
      }
      if (
        response.valid &&
        response.review_confirmed &&
        response.reviewed_artifact &&
        response.reviewed_artifact.policy_digest === previewDigest &&
        response.reviewed_artifact.acknowledged_policy_digest === previewDigest &&
        response.reviewed_artifact.reviewed_by === trimmedReviewer &&
        (response.reviewed_artifact.notes ?? "") === trimmedNotes
      ) {
        // Keep state.validation bound to the active editable snapshot (never replace it
        // with the promoted reviewed export).
        state = {
          ...state,
          confirming: false,
          confirmError: null,
          confirmDiagnostics: [],
          confirmedArtifact: response.reviewed_artifact,
          confirmedRevision: rev,
          confirmedPolicyDigest: previewDigest,
          confirmedReviewedBy: trimmedReviewer,
          confirmedNotes: trimmedNotes,
        };
        emit();
        return { stale: false, ok: true, artifact: response.reviewed_artifact };
      }
      const errMsg = response.detail ?? response.activation_notice ?? "Review confirmation failed.";
      const digestMismatch = response.diagnostics.some((d) => d.code === "BP002_DIGEST_MISMATCH");
      state = {
        ...state,
        confirming: false,
        confirmError: errMsg,
        confirmDiagnostics: response.diagnostics,
        validation: !response.structurally_valid || digestMismatch ? null : state.validation,
        validationRevision: !response.structurally_valid || digestMismatch ? null : state.validationRevision,
        confirmedArtifact: null,
        confirmedRevision: null,
        confirmedPolicyDigest: null,
        confirmedReviewedBy: null,
        confirmedNotes: null,
      };
      emit();
      return {
        stale: false,
        ok: false,
        error: errMsg,
      };
    } catch (error) {
      if (
        reqTicket !== requestSeq ||
        cTicket !== confirmSeq ||
        rev !== state.revision
      ) {
        return { stale: true, ok: false };
      }
      const message = error instanceof Error ? error.message : String(error);
      state = {
        ...state,
        confirming: false,
        confirmError: message,
        confirmDiagnostics: [],
        confirmedArtifact: null,
        confirmedRevision: null,
        confirmedPolicyDigest: null,
        confirmedReviewedBy: null,
        confirmedNotes: null,
      };
      emit();
      return { stale: false, ok: false, error: message };
    }
  }

  return {
    getState: snapshot,
    reset,
    loadCandidate,
    updateDraft,
    toggleToolRole,
    toggleToolBlocked,
    setRawText,
    setReviewerLabel,
    setReviewNotes,
    setAckChecked,
    switchEditorMode,
    invalidateConfirmation,
    runValidate,
    runConfirmReview,
    currentPreviewDigest,
    canExportConfirmed,
  };
}
