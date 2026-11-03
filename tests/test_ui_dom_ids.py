"""Static checks for ui/index.html.

A missing element id makes render code throw, which aborts the whole render
pass (empty lists, stale chips). These tests catch that without a browser.
"""
import re
from pathlib import Path

HTML = Path(__file__).resolve().parents[1] / "ui" / "index.html"


def _html() -> str:
    return HTML.read_text(encoding="utf-8")


def test_every_referenced_dom_id_exists():
    html = _html()
    used = set(re.findall(r'getElementById\(\s*"([^"]+)"\s*\)', html))
    declared = set(re.findall(r'\bid="([^"]+)"', html)) | set(re.findall(r'\bid:\s*"([^"]+)"', html))
    missing = sorted(used - declared)
    assert not missing, f"ids referenced in JS but absent from the markup: {missing}"


def test_no_dangerous_dom_apis():
    html = _html()
    for pattern in (r"\.innerHTML", r"\.outerHTML", r"insertAdjacentHTML", r"document\.write", r"\beval\(", r"new Function"):
        assert not re.search(pattern, html), f"forbidden API in ui/index.html: {pattern}"


def test_no_external_urls():
    html = _html()
    urls = set(re.findall(r'https?://[^\s"\'<>)]+', html))
    allowed = ("http://www.w3.org/", "http://localhost", "http://127.0.0.1", "http://sandbox.local", "http://evil.example")
    bad = sorted(u for u in urls if not u.startswith(allowed))
    assert not bad, f"unexpected external URLs: {bad}"


def test_hidden_attribute_is_enforced_by_css():
    html = _html()
    pattern = r"\[hidden\]\s*\{[^}]*display\s*:\s*none\s*!important"
    assert re.search(pattern, html), "add [hidden] { display: none !important; } to the stylesheet"
