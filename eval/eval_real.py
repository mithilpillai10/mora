"""Evaluation CLI and runner supporting optional --scenarios-dir."""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import ml.eval_real as eval_real

DEFAULT_SCENARIOS_DIR = Path(__file__).resolve().parent / "scenarios"


def load_scenarios(scenarios_dir: Path) -> dict[str, dict]:
    """Load scenarios from directory into a mapping of id -> scenario."""
    scenarios: dict[str, dict] = {}
    for p in sorted(scenarios_dir.glob("*.json")):
        try:
            data = json.loads(p.read_text(encoding="utf-8"))
            if isinstance(data, dict) and "id" in data:
                scenarios[str(data["id"])] = data
        except Exception:
            continue
    return scenarios


def main() -> None:
    parser = argparse.ArgumentParser(description="Evaluate real events against scenarios")
    parser.add_argument(
        "--scenarios-dir",
        type=Path,
        default=DEFAULT_SCENARIOS_DIR,
        help="Directory containing scenario JSON files (default: eval/scenarios)",
    )
    parser.add_argument(
        "--events",
        type=Path,
        default=ROOT / "logs" / "events.jsonl",
        help="Path to events.jsonl log",
    )
    parser.add_argument(
        "--ml-scope",
        choices=("all", "outbound"),
        default="all",
        help="ML evaluation scope (default: all)",
    )
    args = parser.parse_args()

    scenarios = load_scenarios(args.scenarios_dir)
    events: list[dict] = []
    if args.events.is_file():
        for line in args.events.read_text(encoding="utf-8", errors="replace").splitlines():
            line = line.strip()
            if line:
                try:
                    events.append(json.loads(line))
                except Exception:
                    continue

    report = eval_real.evaluate(events, scenarios, write_outputs=True)
    print(f"Evaluated {len(scenarios)} scenarios.")


if __name__ == "__main__":
    main()
