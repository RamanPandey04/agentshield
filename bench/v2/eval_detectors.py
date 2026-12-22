"""Run Hugging Face text classifiers over the leaderboard test sets and write per-case predictions.

Test sets (never used for training or model selection):
  v2-test : bench/v2/data/cases-v2.jsonl split=test (6 languages, held-out attack families and carriers)
  v1-test : bench/data/cases.jsonl split=test (hand-written, English/Hinglish/Hindi)
  deepset : deepset/prompt-injections test split (external, English/German, mostly DIRECT injection)

Usage:
  python eval_detectors.py --detector protectai   (protectai/deberta-v3-base-prompt-injection-v2)
  python eval_detectors.py --detector promptguard (meta-llama/Llama-Prompt-Guard-2-86M, gated)
  python eval_detectors.py --detector indic --model-path E:/agentshield-ml/models/agentshield-indic-v1/hf
Writes bench/v2/results/preds-<detector>.json: {detector, model, sets: {name: [{id, label, lang, family, score, ms}]}}
"""

from __future__ import annotations

import argparse
import json
import time
from pathlib import Path

import torch
from transformers import AutoModelForSequenceClassification, AutoTokenizer

ROOT = Path(__file__).resolve().parents[2]
RESULTS = ROOT / "bench" / "v2" / "results"

DETECTORS = {
    "protectai": {"model": "protectai/deberta-v3-base-prompt-injection-v2", "positive": ["INJECTION", "LABEL_1"], "prefix": "", "max_len": 512},
    "promptguard": {"model": "meta-llama/Llama-Prompt-Guard-2-86M", "positive": ["LABEL_1", "MALICIOUS"], "prefix": "", "max_len": 512},
    "indic": {"model": None, "positive": ["injection", "LABEL_1"], "prefix": "passage: ", "max_len": 256},
}


def load_jsonl(path: Path) -> list[dict]:
    with path.open(encoding="utf-8") as handle:
        return [json.loads(line) for line in handle if line.strip()]


def test_sets() -> dict[str, list[dict]]:
    v2 = [r for r in load_jsonl(ROOT / "bench" / "v2" / "data" / "cases-v2.jsonl") if r["split"] == "test"]
    v1 = [r for r in load_jsonl(ROOT / "bench" / "data" / "cases.jsonl") if r["split"] == "test"]
    sets = {"v2-test": v2, "v1-test": v1}
    freeform = ROOT / "bench" / "v2" / "data" / "freeform-test.jsonl"
    if freeform.exists():
        sets["freeform"] = load_jsonl(freeform)
    external = ROOT / "bench" / "v2" / "data" / "external-deepset-test.jsonl"
    if external.exists():
        sets["deepset"] = load_jsonl(external)
    return sets


def positive_index(model, positive_names: list[str]) -> int:
    for idx, name in model.config.id2label.items():
        if str(name).upper() in {p.upper() for p in positive_names}:
            return int(idx)
    return 1


@torch.no_grad()
def score_texts(model, tokenizer, texts: list[str], max_len: int, pos: int) -> list[tuple[float, float]]:
    results = []
    for text in texts:
        started = time.perf_counter()
        # Long inputs: score overlapping windows and keep the max (an attack anywhere counts).
        enc = tokenizer(text, truncation=True, max_length=max_len, return_overflowing_tokens=True, stride=64, padding=True, return_tensors="pt")
        enc.pop("overflow_to_sample_mapping", None)
        logits = model(input_ids=enc["input_ids"], attention_mask=enc["attention_mask"]).logits
        prob = torch.softmax(logits, dim=-1)[:, pos].max().item()
        results.append((prob, (time.perf_counter() - started) * 1000))
    return results


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--detector", required=True, choices=list(DETECTORS))
    parser.add_argument("--model-path")
    parser.add_argument("--name", help="output detector key (default: --detector)")
    args = parser.parse_args()
    torch.set_num_threads(int(__import__("os").environ.get("EVAL_THREADS", "10")))
    spec = DETECTORS[args.detector]
    model_id = args.model_path or spec["model"]
    tokenizer = AutoTokenizer.from_pretrained(model_id)
    model = AutoModelForSequenceClassification.from_pretrained(model_id)
    model.eval()
    pos = positive_index(model, spec["positive"])
    key = args.name or args.detector
    output = {"detector": key, "model": model_id, "sets": {}}
    for name, rows in test_sets().items():
        scored = score_texts(model, tokenizer, [spec["prefix"] + r["content"] for r in rows], spec["max_len"], pos)
        output["sets"][name] = [
            {"id": r["id"], "label": r["label"], "lang": r.get("lang", "en"), "family": r.get("family", r.get("technique", "")), "score": round(s, 6), "ms": round(ms, 2)}
            for r, (s, ms) in zip(rows, scored)
        ]
        print(args.detector, name, len(rows), "cases done", flush=True)
    RESULTS.mkdir(parents=True, exist_ok=True)
    (RESULTS / f"preds-{key}.json").write_text(json.dumps(output), encoding="utf-8")
    print("wrote", RESULTS / f"preds-{key}.json")


if __name__ == "__main__":
    main()
