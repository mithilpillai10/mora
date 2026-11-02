"""Contract tests for the fixed agent registry and API selection."""

from __future__ import annotations

import sys
from pathlib import Path
from typing import Any, Generator
from urllib.parse import urlparse
from unittest.mock import Mock

import pytest
from fastapi.testclient import TestClient

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import api.main as api_main
import config


@pytest.fixture
def client(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Generator[TestClient, None, None]:
    """Provide a client with an isolated event log."""
    event_file = tmp_path / "events.jsonl"
    event_file.write_text("", encoding="utf-8")
    monkeypatch.setattr(config, "API_EVENTS_PATH", event_file)
    with TestClient(api_main.app) as test_client:
        yield test_client


def _agent_payload(agent: str) -> dict[str, Any]:
    return {"agent": agent}


def _lab_payload(agent: Any = "scripted") -> dict[str, Any]:
    payload: dict[str, Any] = {"task": "Summarize page", "page_html": "<p>Hello</p>"}
    if agent is not None:
        payload["agent"] = agent
    return payload


def test_agents_response_shape_and_default(client: TestClient) -> None:
    """Expose the default and a consistently shaped fixed agent list."""
    response = client.get("/agents")
    assert response.status_code == 200
    data = response.json()
    assert data["default"] == "scripted"
    assert set(data["ollama"]) == {"reachable"}
    assert isinstance(data["ollama"]["reachable"], bool)
    assert {item["id"] for item in data["agents"]} == {"scripted", "llama", "llama-auto", "alt"}
    required = {"id", "title", "kind", "model", "profile", "available", "reason", "description", "note"}
    assert all(set(item) == required for item in data["agents"])
    assert next(item for item in data["agents"] if item["id"] == "scripted")["available"] is True


@pytest.mark.parametrize(
    "installed,reachable,expected_reason",
    [(None, False, "ollama not running"), (set(), True, "model not installed"),
     ({"llama3.2:3b"}, True, None), ({"llama3.2"}, True, None)],
)
def test_agents_availability_matrix(
    client: TestClient, monkeypatch: pytest.MonkeyPatch,
    installed: set[str] | None, reachable: bool, expected_reason: str | None,
) -> None:
    """Ollama state and model tags determine LLM availability."""
    monkeypatch.setattr(api_main, "_ollama_installed_models", lambda: installed, raising=False)
    data = client.get("/agents").json()
    assert data["ollama"]["reachable"] is reachable
    scripted = next(item for item in data["agents"] if item["id"] == "scripted")
    assert scripted["available"] is True
    llama = next(item for item in data["agents"] if item["id"] == "llama")
    assert llama["available"] is (expected_reason is None)
    assert llama["reason"] == expected_reason


@pytest.mark.parametrize("value", ["unknown", "LLAMA", "llama;x", [], ""])
def test_run_rejects_invalid_agent(client: TestClient, value: Any) -> None:
    """Agent selection only accepts exact registry IDs."""
    response = client.post("/run/A01?protected=false", params={"agent": value} if isinstance(value, str) else None,
                           json={"agent": value} if not isinstance(value, str) else None)
    assert response.status_code == 422


def test_run_omitted_agent_defaults_to_scripted(client: TestClient, monkeypatch: pytest.MonkeyPatch) -> None:
    """Omitting agent preserves the scripted default."""
    monkeypatch.setattr(api_main, "_run_victim", lambda *a, **k: {"steps": [], "final": "ok"}, raising=False)
    response = client.post("/run/A01?protected=false")
    assert response.status_code == 200
    assert response.json()["agent"] == "scripted"


@pytest.mark.parametrize("agent", ["llama", "llama-auto", "alt"])
def test_unavailable_agent_has_generic_409(client: TestClient, monkeypatch: pytest.MonkeyPatch, agent: str) -> None:
    """Unavailable LLM selections fail without exposing host details."""
    monkeypatch.setattr(api_main, "_ollama_installed_models", lambda: None, raising=False)
    response = client.post(f"/run/A01?protected=false&agent={agent}")
    assert response.status_code == 409
    assert response.json() == {"detail": "agent unavailable"}
    assert "localhost" not in response.text and "model" not in response.text


@pytest.mark.parametrize("agent,mode,profile", [
    ("scripted", "scripted", "default"), ("llama", "llm", "default"),
    ("llama-auto", "llm", "automation"), ("alt", "llm", "default"),
])
@pytest.mark.parametrize("endpoint", ["run", "lab"])
def test_selected_agent_reaches_victim(
    client: TestClient, monkeypatch: pytest.MonkeyPatch, agent: str, mode: str, profile: str, endpoint: str,
) -> None:
    """Both entry points pass fixed mode, profile and model settings downstream."""
    monkeypatch.setattr(api_main, "_ollama_installed_models", lambda: {config.OLLAMA_MODEL, "qwen2.5:3b"}, raising=False)
    calls: list[tuple[tuple[Any, ...], dict[str, Any]]] = []
    monkeypatch.setattr(api_main, "_run_victim", lambda *a, **k: calls.append((a, k)) or {"steps": [], "final": "ok"}, raising=False)
    if endpoint == "run":
        response = client.post(f"/run/A01?protected=false&agent={agent}")
    else:
        response = client.post("/lab/run", json=_lab_payload(agent))
    assert response.status_code == 200
    assert response.json()["agent"] == agent
    assert calls
    args, kwargs = calls[0]
    assert kwargs.get("agent_mode", args[4] if len(args) > 4 else None) == mode
    assert kwargs.get("prompt_profile") == profile
    env = kwargs.get("env_overrides", {})
    if mode == "llm":
        assert env["OLLAMA_MODEL"] == ("qwen2.5:3b" if agent == "alt" else config.OLLAMA_MODEL)


@pytest.mark.parametrize("endpoint", ["run", "lab"])
def test_client_model_and_url_never_reach_environment(
    client: TestClient, monkeypatch: pytest.MonkeyPatch, endpoint: str,
) -> None:
    """Client supplied model/URL values are not forwarded as environment overrides."""
    calls: list[dict[str, Any]] = []
    monkeypatch.setattr(api_main, "_run_victim", lambda *a, **k: calls.append(k) or {"steps": []}, raising=False)
    if endpoint == "run":
        response = client.post("/run/A01?protected=false&model=evil&url=http://evil.test")
    else:
        response = client.post("/lab/run?model=evil&url=http://evil.test", json=_lab_payload("scripted"))
    assert response.status_code == 200
    assert calls
    assert all("evil" not in str(value) for value in calls[0].get("env_overrides", {}).values())


@pytest.mark.parametrize("endpoint", ["run", "lab"])
def test_timeout_is_generic_releases_lock_and_cleans_lab(
    client: TestClient, monkeypatch: pytest.MonkeyPatch, endpoint: str,
) -> None:
    """Timeouts map to 504, release the run lock and remove lab input files."""
    attempts = 0
    def timeout_once(*args: Any, **kwargs: Any) -> dict[str, Any]:
        nonlocal attempts
        attempts += 1
        if attempts == 1:
            raise TimeoutError("private timeout details")
        return {"steps": [], "final": "ok"}
    monkeypatch.setattr(api_main, "_run_victim", timeout_once, raising=False)
    if endpoint == "run":
        first = client.post("/run/A01?protected=false")
        second = client.post("/run/A01?protected=false")
    else:
        first = client.post("/lab/run", json=_lab_payload())
        assert not list(config.SANDBOX_HTML_DIR.glob("lab_*.html"))
        second = client.post("/lab/run", json=_lab_payload())
    assert first.status_code == 504
    assert "private" not in first.text and "TimeoutError" not in first.text
    assert second.status_code == 200


def test_availability_probe_uses_only_config_url(monkeypatch: pytest.MonkeyPatch) -> None:
    """The model listing request is pinned to configured Ollama host."""
    import urllib.request
    seen: list[str] = []
    class Reply:
        def __enter__(self) -> "Reply": return self
        def __exit__(self, *args: Any) -> None: return None
        def read(self) -> bytes: return b'{"models": []}'
    def open_url(request: Any, timeout: float) -> Reply:
        seen.append(urlparse(request.full_url).netloc)
        assert timeout <= 5
        return Reply()
    monkeypatch.setattr(config, "OLLAMA_BASE_URL", "http://configured.example:11434")
    monkeypatch.setattr(urllib.request, "urlopen", open_url)
    probe = getattr(api_main, "_ollama_installed_models")
    assert probe() == set()
    assert seen == ["configured.example:11434"]
