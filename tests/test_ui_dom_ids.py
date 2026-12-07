"""Zero-build workbench contracts across the shipped shell and native modules."""

from html.parser import HTMLParser
from pathlib import Path
import re


UI = Path(__file__).resolve().parents[1] / "ui"
HTML = (UI / "index.html").read_text(encoding="utf-8")
CSS = (UI / "styles.css").read_text(encoding="utf-8")
MODULES = {p.name: p.read_text(encoding="utf-8") for p in (UI / "js").glob("*.js")}
FRAMES = {
    "route-in", "route-out", "card-settle", "fade-slide-in", "highlight-new-row",
    "shimmer", "live-pulse", "progress-shimmer", "connector-nudge", "aurora-drift",
    "flow-stream", "bento-in", "spectrum-sweep", "packet-flow", "brand-dot-hold",
    "wave-draw", "tick-in", "matrix-rise", "pulse-line",
}


class Shell(HTMLParser):
    def __init__(self):
        super().__init__()
        self.ids = []
        self.scripts = []
        self.styles = []
        self.routes = []

    def handle_starttag(self, tag, attrs):
        data = dict(attrs)
        if "id" in data:
            self.ids.append(data["id"])
        if tag == "script":
            self.scripts.append((data.get("type"), data.get("src")))
        if tag == "link" and data.get("rel") == "stylesheet":
            self.styles.append(data.get("href"))
        if tag == "a" and data.get("href", "").startswith("#"):
            self.routes.append(data["href"][1:])


def test_every_referenced_dom_id_exists():
    shell = Shell()
    shell.feed(HTML)
    assert len(shell.ids) == len(set(shell.ids))
    assert shell.scripts == [("module", "/js/app.js")]
    assert shell.styles == ["/styles.css"]
    assert set(shell.routes) == {"stream", "lab", "trifecta", "ledger"} <= set(shell.ids)
    assert set(MODULES) == {"app.js", "dom.js", "stream.js", "lab.js", "trifecta.js", "ledger.js"}
    for name, code in MODULES.items():
        used = re.findall(r"""getElementById\(\s*["']([^"']+)["']\s*\)""", code)
        assert not set(used) - set(shell.ids), name


def test_no_dangerous_dom_apis():
    forbidden = [
        rb"\.innerHTML\b", rb"\.outerHTML\b", rb"insertAdjacentHTML", rb"document\s*\.\s*write",
        rb"\beval\s*\(", rb"\bnew\s+Function\b", rb"\bsetAttribute\s*\([^,]+,\s*false\s*\)",
    ]
    for path in UI.rglob("*"):
        if path.is_file():
            data = path.read_bytes()
            for pattern in forbidden:
                assert not re.search(pattern, data, re.I), (path, pattern)


def test_no_external_urls():
    for path in UI.rglob("*"):
        if not path.is_file() or path.suffix == ".ttf":
            continue
        allowed = {"http://www.w3.org/2000/svg"}
        if path == UI / "fonts" / "OFL.txt":
            allowed.update({"https://github.com/itfoundry/Poppins", "https://openfontlicense.org"})
        urls = re.findall(r"""(?:https?:)?//[a-z0-9.-]+(?::\d+)?[^\s'"><)]*""",
                          path.read_text(encoding="utf-8"), re.I)
        assert set(urls) <= allowed, (path, set(urls) - allowed)


def test_hidden_attribute_is_first_rule_and_u7_animations_survive():
    assert CSS.startswith("[hidden] { display: none !important; }")
    names = re.findall(r"@keyframes\s+([\w-]+)", CSS)
    assert len(names) == 19
    assert set(names) == FRAMES
