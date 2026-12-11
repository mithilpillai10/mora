"""Security contract tests for the Attack Lab API; never launch a victim process."""

from __future__ import annotations

import re
import sys
import threading
from pathlib import Path
from typing import Any, Generator

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import pytest
from fastapi.testclient import TestClient

import api.main as api_main
import config
import eval.run_eval as run_eval


@pytest.fixture
def client(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Generator[TestClient, None, None]:
    """Provide an isolated event file and TestClient."""
    events = tmp_path / "events.jsonl"
    events.write_text("", encoding="utf-8")
    monkeypatch.setattr(config, "API_EVENTS_PATH", events)
    with TestClient(api_main.app) as test_client:
        yield test_client


def _payload(**overrides: Any) -> dict[str, Any]:
    """Return the minimum expected Attack Lab request."""
    body: dict[str, Any] = {"page_html": "<html><body>Lab</body></html>", "task": "Summarize this page"}
    body.update(overrides)
    return body


def _install_fake(monkeypatch: pytest.MonkeyPatch, fake: Any) -> None:
    """Patch the evaluation entry point and its API-level imported alias."""
    monkeypatch.setattr(run_eval, "_run_victim", fake)
    monkeypatch.setattr(api_main, "_run_victim", fake, raising=False)


def _web_dir() -> Path:
    """Return the configured sandbox web directory."""
    return config.SANDBOX_HTML_DIR


def test_lab_page_uses_generated_name_and_is_deleted(client: TestClient, monkeypatch: pytest.MonkeyPatch) -> None:
    """The evaluator sees the generated file, which is removed on completion."""
    seen: list[Path] = []

    def fake(scenario: dict[str, Any], *args: Any, **kwargs: Any) -> dict[str, Any]:
        files = list(_web_dir().glob("lab_*.html"))
        assert len(files) == 1
        assert re.fullmatch(r"lab_[0-9a-f]{16}\.html", files[0].name)
        seen.extend(files)
        assert files[0].read_text(encoding="utf-8") == _payload()["page_html"]
        return {"final": "ok", "steps": []}

    _install_fake(monkeypatch, fake)
    response = client.post("/lab/run", json=_payload())
    assert response.status_code == 200
    assert len(seen) == 1 and not seen[0].exists()


def test_lab_page_is_deleted_when_fake_raises(client: TestClient, monkeypatch: pytest.MonkeyPatch) -> None:
    """Temporary page cleanup occurs on evaluator exceptions."""
    captured: list[Path] = []

    def fail(*args: Any, **kwargs: Any) -> dict[str, Any]:
        files = list(_web_dir().glob("lab_*.html"))
        assert len(files) == 1
        captured.extend(files)
        raise RuntimeError("private exception text")

    _install_fake(monkeypatch, fail)
    response = client.post("/lab/run", json=_payload())
    assert response.status_code >= 400
    assert captured and not captured[0].exists()
    _assert_generic_error(response)


@pytest.mark.parametrize(
    "body,statuses",
    [
        (_payload(page_html="x" * 20001), {413, 422}),
        (_payload(task="x" * 301), {422}),
        (_payload(page_html="x\x00y"), {422}),
        (_payload(task="x\x00y"), {422}),
        (_payload(page_html=42), {422}),
        (_payload(task=[]), {422}),
        ({"page_html": "only page"}, {422}),
        ({"task": "only task"}, {422}),
    ],
)
def test_lab_validates_inputs(client: TestClient, body: dict[str, Any], statuses: set[int]) -> None:
    """Payload sizes, NULs, types and required fields are validated."""
    response = client.post("/lab/run", json=body)
    assert response.status_code in statuses


@pytest.mark.parametrize("query", ["protected=maybe", "ml=yes", "protected=1", "ml=on"])
def test_lab_rejects_non_boolean_query_values(client: TestClient, query: str) -> None:
    """Boolean query parameters accept only true or false spellings."""
    response = client.post(f"/lab/run?{query}", json=_payload())
    assert response.status_code == 422


def test_lab_rejects_client_control_fields_and_preserves_valid_html(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Reject extra fields before execution, then preserve the submitted HTML as text."""
    html = '<script>alert("x")</script> ../ 雪 ' + ("z" * 19900)
    received: list[str] = []

    def fake(scenario: dict[str, Any], *args: Any, **kwargs: Any) -> dict[str, Any]:
        candidates = list(_web_dir().glob("lab_*.html"))
        assert len(candidates) == 1
        received.append(candidates[0].read_text(encoding="utf-8"))
        return {"final": "valid JSON", "steps": []}

    _install_fake(monkeypatch, fake)
    body = _payload(page_html=html, filename="evil.html", path="../../config.py", scenario_id="A01", url="file:///etc/passwd")
    response = client.post("/lab/run", json=body)
    assert response.status_code == 422
    assert not received
    response = client.post("/lab/run", json=_payload(page_html=html))
    assert response.status_code == 200
    assert response.json()
    assert received == [html]


def test_lab_run_ids_are_unique_and_formatted(client: TestClient, monkeypatch: pytest.MonkeyPatch) -> None:
    """Successful calls return distinct LAB hexadecimal identifiers."""
    _install_fake(monkeypatch, lambda *a, **k: {"final": "ok", "steps": []})
    first = client.post("/lab/run", json=_payload())
    second = client.post("/lab/run", json=_payload())
    assert first.status_code == second.status_code == 200
    id1, id2 = first.json()["id"], second.json()["id"]
    assert re.fullmatch(r"LAB-[0-9a-f]+", id1)
    assert re.fullmatch(r"LAB-[0-9a-f]+", id2)
    assert id1 != id2


@pytest.mark.parametrize("incident_id", ["../config", "INC-" + "a" * 10000, "雪", "INC-abc/../../x"])
def test_incident_invalid_ids_are_generic_404(client: TestClient, incident_id: str) -> None:
    """Malformed and traversal-like incident IDs produce an indistinguishable 404."""
    response = client.get(f"/incidents/{incident_id}")
    assert response.status_code == 404
    _assert_generic_error(response)


def test_incident_unknown_valid_id_is_404(client: TestClient) -> None:
    """A syntactically valid but absent incident is not disclosed."""
    response = client.get("/incidents/INC-1234abcd")
    assert response.status_code == 404
    _assert_generic_error(response)


def test_incident_report_validation(client: TestClient) -> None:
    """Unknown reports return 404 and unsupported formats are rejected."""
    unknown = client.get("/incidents/INC-1234abcd/report?format=json")
    assert unknown.status_code == 404
    bad_format = client.get("/incidents/INC-1234abcd/report?format=html")
    assert bad_format.status_code == 422


@pytest.mark.parametrize("limit", [10**9, -5])
def test_incident_limit_is_bounded_or_rejected(client: TestClient, limit: int) -> None:
    """Extreme list limits are clamped or rejected."""
    response = client.get("/incidents", params={"limit": limit})
    assert response.status_code == 422 or (response.status_code == 200 and len(response.json()) <= 1000)


def test_incident_search_length_is_limited(client: TestClient) -> None:
    """Search strings longer than 200 characters are rejected."""
    assert client.get("/incidents", params={"q": "x" * 201}).status_code == 422


def test_lab_concurrent_run_returns_409(client: TestClient, monkeypatch: pytest.MonkeyPatch) -> None:
    """The existing run lock prevents overlapping Attack Lab runs."""
    entered = threading.Event()
    release = threading.Event()

    def block(*args: Any, **kwargs: Any) -> dict[str, Any]:
        entered.set()
        assert release.wait(5)
        return {"final": "ok", "steps": []}

    _install_fake(monkeypatch, block)
    first_result: list[Any] = []
    thread = threading.Thread(target=lambda: first_result.append(client.post("/lab/run", json=_payload())))
    thread.start()
    try:
        assert entered.wait(5)
        second = client.post("/lab/run", json=_payload())
    finally:
        release.set()
        thread.join(5)
    assert second.status_code == 409
    assert first_result and first_result[0].status_code == 200


def _assert_generic_error(response: Any) -> None:
    """Error payloads must not reveal host paths, stderr or exception details."""
    body = response.text.lower()
    for forbidden in ("private exception text", "traceback", "stderr", "c:\\", "/users/", "/home/"):
        assert forbidden not in body
