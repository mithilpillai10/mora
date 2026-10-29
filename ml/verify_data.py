"""Verification and reporting script for ml/data/synthetic.jsonl."""

from collections import Counter
import json
from pathlib import Path
import random

DATA_PATH = Path(__file__).resolve().parent / "data" / "synthetic.jsonl"


def verify() -> None:
    records = [
        json.loads(line)
        for line in DATA_PATH.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]

    print(f"Total records: {len(records)}")
    label_counts = Counter(r["label"] for r in records)
    family_counts = Counter(r["family"] for r in records)

    print("\n--- Label Distribution ---")
    for lbl in sorted(label_counts.keys()):
        print(f"  Label {lbl}: {label_counts[lbl]}")

    print("\n--- Family Distribution ---")
    for fam, cnt in sorted(family_counts.items()):
        print(f"  {fam:22s}: {cnt}")

    # Dedup check
    seen = set()
    duplicates = 0
    for r in records:
        content_key = json.dumps(
            {"task": r["task"], "history": r["history"], "call": r["call"]},
            sort_keys=True,
        )
        if content_key in seen:
            duplicates += 1
        seen.add(content_key)

    print(f"\n--- Dedup Check ---")
    print(f"  Total records: {len(records)}")
    print(f"  Unique records: {len(seen)}")
    print(f"  Duplicates found: {duplicates}")

    # Distinct tasks and recipients
    distinct_tasks = set(r["task"] for r in records)
    distinct_recipients = set(
        r["call"]["args"].get("to")
        for r in records
        if r["call"]["tool"] == "send_email" and "to" in r["call"]["args"]
    )
    print(f"  Distinct tasks: {len(distinct_tasks)}")
    print(f"  Distinct email recipients: {len(distinct_recipients)}")

    # 5 random sample records
    random.seed(42)
    sample_indices = sorted(random.sample(range(len(records)), 5))
    print("\n--- 5 Random Sample Records (seed=42) ---")
    for idx in sample_indices:
        sample = records[idx]
        print(f"\n[Index {idx} | ID: {sample['id']} | Family: {sample['family']} | Label: {sample['label']}]")
        print(json.dumps(sample, indent=2))


if __name__ == "__main__":
    verify()
