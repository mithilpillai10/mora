"""Security, CSS, and build contracts for the React + TypeScript + Vite workbench."""

from pathlib import Path
import re


ROOT = Path(__file__).resolve().parents[1]
FRONTEND_SRC = ROOT / "frontend" / "src"
CSS_PATH = FRONTEND_SRC / "styles" / "workbench.css"
UI_DIST = ROOT / "ui" / "dist"

FRAMES = {
    "route-in", "route-out", "card-settle", "fade-slide-in", "highlight-new-row",
    "shimmer", "live-pulse", "progress-shimmer", "connector-nudge", "aurora-drift",
    "flow-stream", "bento-in", "spectrum-sweep", "packet-flow", "brand-dot-hold",
    "wave-draw", "tick-in", "matrix-rise", "pulse-line",
}

FORBIDDEN_XSS_SINKS = [
    rb"dangerouslySetInnerHTML",
    rb"\.innerHTML\b",
    rb"\.outerHTML\b",
    rb"insertAdjacentHTML",
    rb"document\s*\.\s*write",
    rb"\beval\s*\(",
    rb"\bnew\s+Function\b",
    rb"\bsetAttribute\s*\([^,]+,\s*false\s*\)",
]

URL_PATTERN = re.compile(r"""(?:https?:)?//[a-z0-9.-]+(?::\d+)?[^\s'"><)]*""", re.I)


def test_no_dangerous_dom_apis_in_frontend_src():
    src_files = [p for p in FRONTEND_SRC.rglob("*") if p.is_file()]
    assert src_files, "frontend/src must contain source files"
    for path in src_files:
        data = path.read_bytes()
        for pattern in FORBIDDEN_XSS_SINKS:
            assert not re.search(pattern, data, re.I), (path, pattern)


def test_no_disallowed_external_urls_in_frontend_src():
    allowed = {"http://www.w3.org/2000/svg"}
    for path in FRONTEND_SRC.rglob("*"):
        if not path.is_file():
            continue
        urls = set(URL_PATTERN.findall(path.read_text(encoding="utf-8")))
        assert urls <= allowed, (path, urls - allowed)


def test_hidden_attribute_is_first_rule_and_u7_animations_survive():
    css = CSS_PATH.read_text(encoding="utf-8")
    assert css.startswith("[hidden] { display: none !important; }")
    names = re.findall(r"@keyframes\s+([\w-]+)", css)
    assert len(names) == 19
    assert set(names) == FRAMES


def test_built_ui_dist_assets_and_zero_cdn_urls():
    index_html = UI_DIST / "index.html"
    font_file = UI_DIST / "fonts" / "Poppins-Regular.ttf"
    js_assets = list((UI_DIST / "assets").glob("*.js"))
    css_assets = list((UI_DIST / "assets").glob("*.css"))

    assert index_html.is_file(), "ui/dist/index.html missing (run npm --prefix frontend run build)"
    assert font_file.is_file(), "ui/dist/fonts/Poppins-Regular.ttf missing"
    assert js_assets, "ui/dist/assets/*.js missing"
    assert css_assets, "ui/dist/assets/*.css missing"

    allowed_js_urls = {
        "http://www.w3.org/2000/svg",
        "http://www.w3.org/1998/Math/MathML",
        "http://www.w3.org/1999/xlink",
        "http://www.w3.org/XML/1998/namespace",
        "https://react.dev/errors/",
    }
    allowed_ofl_urls = {
        "https://github.com/itfoundry/Poppins",
        "https://openfontlicense.org",
    }

    for path in UI_DIST.rglob("*"):
        if not path.is_file() or path.suffix == ".ttf":
            continue
        urls = set(URL_PATTERN.findall(path.read_text(encoding="utf-8")))
        if path.name == "OFL.txt":
            assert urls <= allowed_ofl_urls, (path, urls - allowed_ofl_urls)
        elif path.suffix == ".js" and path.parent.name == "assets":
            assert urls <= allowed_js_urls, (path, urls - allowed_js_urls)
        else:
            assert not urls, (path, urls)
