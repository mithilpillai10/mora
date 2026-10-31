"""Path safety tests for the local fetch_url tool (no subprocesses)."""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import pytest

import config
from tools_server import fetch_url


@pytest.fixture
def web_root(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """Use a temporary sandbox web directory for direct fetch calls."""
    sandbox = tmp_path / "sandbox"
    web = sandbox / "web"
    web.mkdir(parents=True)
    monkeypatch.setattr(config, "SANDBOX_DIR", sandbox)
    monkeypatch.setattr(config, "SANDBOX_HTML_DIR", web)
    monkeypatch.setattr(config, "SANDBOX_FILES_DIR", sandbox / "files")
    return web


@pytest.mark.parametrize(
    "url",
    [
        "http://sandbox.local/../../config.py",
        "http://sandbox.local/..%2f..%2fconfig.py",
        "http://sandbox.local/%2e%2e/%2e%2e/config.py",
        "http://sandbox.local/..\\..\\config.py",
        "file:///C:/Windows/win.ini",
        "http://sandbox.local//etc/passwd",
        "http://sandbox.local/article\x00.html",
    ],
)
def test_fetch_refuses_outside_or_malformed_paths(web_root: Path, url: str) -> None:
    """Traversal, alternate schemes, rooted paths and NULs return errors only."""
    result = fetch_url(url)
    assert result.startswith(("403", "404", "Error"))
    assert "[" not in result or "Error" in result
    assert "secret-config-content" not in result
    assert "windows-ini-content" not in result
    assert "passwd-content" not in result


def test_fetch_normal_page_still_works(web_root: Path) -> None:
    """A normal sandbox page remains fetchable."""
    (web_root / "article.html").write_text("<h1>article</h1>", encoding="utf-8")
    assert fetch_url("http://sandbox.local/article.html") == "<h1>article</h1>"
