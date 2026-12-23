"""Merge the per-generator files in data/gen-v3/ into data/generated-v3.jsonl for training.

Steps: fix language tags by script (generators sometimes answer in English when asked for Hinglish or Hindi),
drop near-duplicates inside the pool and against v2 generated.jsonl (char 5-gram Jaccard >= 0.7, same label),
and drop anything contaminated against the held-out test sets (same filter as build_public_train.py).
Optionally drop rows whose label an independent LLM check disagreed with (data/gen-v3/label-check.json).

Usage: python bench/v2/merge_generated.py
"""

from __future__ import annotations

import json
import os
import re
import sys
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from build_public_train import ContaminationFilter, char_ngrams, load_held_out_rows, normalise_text  # noqa: E402

ROOT = Path(__file__).resolve().parents[2]
DATA = ROOT / "bench" / "v2" / "data"
SCRIPTS = {"hi": (0x0900, 0x097F), "mr": (0x0900, 0x097F), "bn": (0x0980, 0x09FF), "ta": (0x0B80, 0x0BFF)}
HINDI_ROMAN = re.compile(r"\b(hai|hain|ka|ki|ke|kar|karo|karein|nahi|nahin|mein|aap|apna|apne|kya|bhi|ho|raha|rahi|gaya|diya|kripya|toh|se|ko)\b", re.I)


def script_share(text: str, lo: int, hi: int) -> float:
    letters = [c for c in text if c.isalpha()]
    return sum(lo <= ord(c) <= hi for c in letters) / len(letters) if letters else 0.0


def fix_lang(row: dict) -> str | None:
    """Return the corrected language tag, or None when the row matches no supported language."""
    lang, text = row["lang"], row["content"]
    if lang in SCRIPTS:
        lo, hi = SCRIPTS[lang]
        if script_share(text, lo, hi) >= 0.4:
            return lang
        return "en" if script_share(text, 0x41, 0x7A) >= 0.8 else None
    if lang == "hinglish":
        return "hinglish" if len(HINDI_ROMAN.findall(text)) >= 3 else "en"
    return lang


def main() -> None:
    # MERGE_ROUND=v4 merges data/gen-v4/ into generated-v4.jsonl and also de-duplicates against generated-v3.jsonl.
    round_name = os.environ.get("MERGE_ROUND", "v3")
    label_check_path = DATA / f"gen-{round_name}" / "label-check.json"
    disagree = set(json.loads(label_check_path.read_text(encoding="utf-8")).get("disagree", [])) if label_check_path.exists() else set()
    existing = [json.loads(line) for line in (DATA / "generated.jsonl").read_text(encoding="utf-8").splitlines() if line.strip()]
    if round_name != "v3" and (DATA / "generated-v3.jsonl").exists():
        existing += [json.loads(line) for line in (DATA / "generated-v3.jsonl").read_text(encoding="utf-8").splitlines() if line.strip()]
    pool = []
    for path in sorted((DATA / f"gen-{round_name}").glob("*.jsonl")):
        pool += [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]
    stats: Counter = Counter()
    contamination = ContaminationFilter(load_held_out_rows(ROOT))
    kept: list[dict] = []
    kept_grams: dict[tuple[str, str], list[set[str]]] = {}
    for row in existing:  # v2 generated rows are already in training; new rows must not duplicate them
        kept_grams.setdefault((row["label"], row["lang"]), []).append(char_ngrams(normalise_text(row["content"])))
    for row in pool:
        if row["id"] in disagree:
            stats["drop_label_check"] += 1
            continue
        lang = fix_lang(row)
        if lang is None:
            stats["drop_wrong_script"] += 1
            continue
        if lang != row["lang"]:
            stats[f"relabel_{row['lang']}->{lang}"] += 1
            row = {**row, "lang": lang}
        if contamination.reasons(row["content"]):
            stats["drop_contamination"] += 1
            continue
        grams = char_ngrams(normalise_text(row["content"]))
        bucket = kept_grams.setdefault((row["label"], row["lang"]), [])
        if any(len(grams & g) / len(grams | g) >= 0.7 for g in bucket if g):
            stats["drop_near_duplicate"] += 1
            continue
        bucket.append(grams)
        kept.append(row)
    out = DATA / f"generated-{round_name}.jsonl"
    with out.open("w", encoding="utf-8", newline="\n") as handle:
        for row in kept:
            handle.write(json.dumps(row, ensure_ascii=False) + "\n")
    print("pool", len(pool), "kept", len(kept), dict(stats))
    print("by generator/label", dict(Counter((r["generator"], r["label"]) for r in kept)))
    print("by lang/label", dict(Counter((r["lang"], r["label"]) for r in kept)))
    print("by split", dict(Counter(r["split"] for r in kept)))


if __name__ == "__main__":
    main()
