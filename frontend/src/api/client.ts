import { useEffect, useRef } from "react";
import type { ConnectionStatus, EventFrame } from "../types/api";

const STORAGE_KEY = "mora.bearerToken";

function readStoredToken(): string {
  try {
    return sessionStorage.getItem(STORAGE_KEY) || "";
  } catch {
    return "";
  }
}

function writeStoredToken(token: string): void {
  try {
    if (token) sessionStorage.setItem(STORAGE_KEY, token);
    else sessionStorage.removeItem(STORAGE_KEY);
  } catch {
    // Ignore storage errors in restricted contexts.
  }
}

let credential = { token: readStoredToken() };
let pendingAuth: Promise<void> | undefined;
let authPrompter: (() => Promise<string>) | undefined;

export function registerAuthPrompter(prompter: () => Promise<string>): () => void {
  authPrompter = prompter;
  return () => {
    if (authPrompter === prompter) authPrompter = undefined;
  };
}

function setToken(token: string): void {
  credential = { token };
  writeStoredToken(token);
}

async function askToken(): Promise<void> {
  if (pendingAuth) return pendingAuth;
  if (!authPrompter) {
    throw new Error("Gateway authentication required.");
  }
  const prompter = authPrompter;
  pendingAuth = prompter()
    .then((token) => {
      const cleaned = token.trim();
      if (!cleaned) throw new Error("Gateway authentication required.");
      setToken(cleaned);
    })
    .finally(() => {
      pendingAuth = undefined;
    });
  return pendingAuth;
}

export interface ApiFetchOptions {
  body?: unknown;
  method?: string;
  asText?: boolean;
  acceptStatuses?: number[];
}

export async function apiFetch<T = unknown>(
  path: string,
  { body, method = "GET", asText = false, acceptStatuses }: ApiFetchOptions = {},
): Promise<T> {
  const request = (token: string) => {
    const headers: Record<string, string> = {};
    if (body !== undefined) headers["Content-Type"] = "application/json";
    if (token) headers.Authorization = `Bearer ${token}`;
    return fetch(path, {
      method,
      mode: "same-origin",
      cache: "no-store",
      headers,
      body: body === undefined ? undefined : JSON.stringify(body),
    });
  };

  const original = credential;
  let response = await request(original.token);
  if (response.status === 401) {
    if (pendingAuth) {
      await pendingAuth;
    } else if (credential === original) {
      setToken("");
      await askToken();
    }
    const replacement = credential;
    if (replacement.token) {
      response = await request(replacement.token);
      if (response.status === 401 && credential === replacement) {
        setToken("");
      }
    }
  }

  const accepted = response.ok || (acceptStatuses?.includes(response.status) ?? false);
  if (!accepted) {
    let detail: unknown;
    try {
      const data = (await response.json()) as { detail?: unknown };
      detail = data?.detail;
    } catch {
      detail = undefined;
    }
    throw new Error(typeof detail === "string" ? detail : `Request failed (${response.status})`);
  }

  if (asText) {
    return (await response.text()) as T;
  }
  return (await response.json()) as T;
}

export interface UseEventStreamOptions {
  enabled: boolean;
  onFrame: (frame: EventFrame) => void;
  onStatus: (status: ConnectionStatus) => void;
  onOpen: () => void;
}

export function useEventStream({
  enabled,
  onFrame,
  onStatus,
  onOpen,
}: UseEventStreamOptions): void {
  const onFrameRef = useRef(onFrame);
  const onStatusRef = useRef(onStatus);
  const onOpenRef = useRef(onOpen);

  useEffect(() => {
    onFrameRef.current = onFrame;
    onStatusRef.current = onStatus;
    onOpenRef.current = onOpen;
  });

  useEffect(() => {
    if (!enabled) return;

    let retry = 1000;
    let stopped = false;
    let socket: WebSocket | undefined;
    let timer: ReturnType<typeof setTimeout> | undefined;

    function scheduleReconnect() {
      if (stopped) return;
      onStatusRef.current("Reconnecting");
      timer = setTimeout(connect, retry);
      retry = Math.min(30000, retry * 2);
    }

    async function connect() {
      if (stopped) return;
      const url = new URL("/ws", window.location.href);
      url.protocol = window.location.protocol === "https:" ? "wss:" : "ws:";
      try {
        const { ticket } = await apiFetch<{ ticket: string | null }>("/ws/ticket", { method: "POST" });
        if (stopped) return;
        if (ticket) url.searchParams.set("ticket", ticket);
        socket = new WebSocket(url);
      } catch {
        scheduleReconnect();
        return;
      }
      socket.onopen = () => {
        retry = 1000;
        onStatusRef.current("Live");
        onOpenRef.current();
      };
      socket.onmessage = ({ data }) => {
        let frame: unknown;
        try {
          frame = JSON.parse(String(data));
        } catch {
          return;
        }
        if (frame && typeof frame === "object") {
          onFrameRef.current(frame as EventFrame);
        }
      };
      socket.onclose = scheduleReconnect;
    }

    void connect();

    return () => {
      stopped = true;
      if (timer !== undefined) clearTimeout(timer);
      socket?.close();
    };
  }, [enabled]);
}
