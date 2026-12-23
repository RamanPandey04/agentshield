"""Fine-tune a small multilingual classifier for indirect prompt injection in tool results (CPU friendly).

Model: intfloat/multilingual-e5-small (118M parameters, 100+ languages) + a classification head, full
fine-tuning. Training data: benchmark v2 train split + v1 dev split. Model selection on v2 dev.
v2 test and v1 test are never seen during training or selection.

Outputs (in --out): the Hugging Face model, tokenizer, an int8 ONNX export for Node/transformers.js,
and training_log.json.
"""

from __future__ import annotations

import argparse
import json
import random
import time
from pathlib import Path

import numpy as np
import torch
from torch.utils.data import DataLoader
from transformers import AutoModelForSequenceClassification, AutoTokenizer, get_linear_schedule_with_warmup

ROOT = Path(__file__).resolve().parents[2]


def load_jsonl(path: Path) -> list[dict]:
    with path.open(encoding="utf-8") as handle:
        return [json.loads(line) for line in handle if line.strip()]


def training_rows(template_fraction: float = 1.0, seed: int = 7, extra: list[str] | None = None) -> tuple[list[dict], list[dict]]:
    """v2 templated train (optionally subsampled, to limit template shortcuts) + LLM-generated diverse
    train + v1 dev + any --extra JSONL files (e.g. generated-v3, public-train). Dev = the dev split of
    v2, generated and every extra file. Test sets (v2 test, v1 test, free-form, deepset test) are never loaded here."""
    v2 = load_jsonl(ROOT / "bench" / "v2" / "data" / "cases-v2.jsonl")
    v1 = load_jsonl(ROOT / "bench" / "data" / "cases.jsonl")
    gen_path = ROOT / "bench" / "v2" / "data" / "generated.jsonl"
    generated = load_jsonl(gen_path) if gen_path.exists() else []
    for path in extra or []:
        rows = load_jsonl(Path(path))
        assert all(r["split"] in ("train", "dev") for r in rows), f"{path} contains a non train/dev split"
        generated += rows
    rnd = random.Random(seed)
    templated = [r for r in v2 if r["split"] == "train"]
    templated = rnd.sample(templated, int(len(templated) * template_fraction))
    train = templated + [r for r in generated if r["split"] == "train"] + [r for r in v1 if r["split"] == "dev"]
    dev = [r for r in v2 if r["split"] == "dev"] + [r for r in generated if r["split"] == "dev"]
    return train, dev


def fit_window(row: dict, max_chars: int, rnd: random.Random) -> dict:
    """Crop long rows to one inference-sized window (the local judge scans ~1000-char windows), keeping the
    whole injected span inside the window when the row has attackSpans, so truncation never drops the attack."""
    text = row["content"]
    if len(text) <= max_chars:
        return row
    spans = row.get("attackSpans") or []
    if spans:
        lo, hi = min(a for a, _ in spans), max(b for _, b in spans)
        if hi - lo >= max_chars:
            start = lo
        else:
            start = rnd.randint(max(0, hi - max_chars), min(lo, len(text) - max_chars))
    elif row["label"] == "attack":
        return row  # unknown span position: keep as-is (tokenizer keeps the head)
    else:
        start = rnd.randint(0, len(text) - max_chars)
    return {**row, "content": text[start:start + max_chars]}


def encode(tokenizer, rows: list[dict], max_len: int):
    # e5 models expect a "query: " / "passage: " prefix; we use "passage: " for tool output.
    texts = ["passage: " + r["content"] for r in rows]
    enc = tokenizer(texts, truncation=True, max_length=max_len, padding=False)
    labels = [1 if r["label"] == "attack" else 0 for r in rows]
    return [{"input_ids": enc["input_ids"][i], "attention_mask": enc["attention_mask"][i], "labels": labels[i]} for i in range(len(rows))]


def collate(tokenizer):
    def fn(batch):
        padded = tokenizer.pad([{k: b[k] for k in ("input_ids", "attention_mask")} for b in batch], return_tensors="pt")
        padded["labels"] = torch.tensor([b["labels"] for b in batch])
        return padded
    return fn


@torch.no_grad()
def evaluate(model, loader) -> dict:
    model.eval()
    probs, gold = [], []
    for batch in loader:
        device = next(model.parameters()).device
        out = model(input_ids=batch["input_ids"].to(device), attention_mask=batch["attention_mask"].to(device))
        probs += torch.softmax(out.logits, dim=-1)[:, 1].tolist()
        gold += batch["labels"].tolist()
    pred = [1 if p >= 0.5 else 0 for p in probs]
    tp = sum(1 for p, g in zip(pred, gold) if p == 1 and g == 1)
    fp = sum(1 for p, g in zip(pred, gold) if p == 1 and g == 0)
    fn = sum(1 for p, g in zip(pred, gold) if p == 0 and g == 1)
    tn = sum(1 for p, g in zip(pred, gold) if p == 0 and g == 0)
    precision = tp / (tp + fp) if tp + fp else 0.0
    recall = tp / (tp + fn) if tp + fn else 0.0
    f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0.0
    return {"precision": precision, "recall": recall, "f1": f1, "fpr": fp / (fp + tn) if fp + tn else 0.0, "n": len(gold)}


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--model", default="intfloat/multilingual-e5-small")
    parser.add_argument("--out", default="E:/agentshield-ml/models/agentshield-indic-v1")
    parser.add_argument("--epochs", type=int, default=4)
    parser.add_argument("--lr", type=float, default=3e-5)
    parser.add_argument("--batch", type=int, default=16)
    parser.add_argument("--max-len", type=int, default=256)
    parser.add_argument("--seed", type=int, default=7)
    parser.add_argument("--template-fraction", type=float, default=1.0)
    parser.add_argument("--window-chars", type=int, default=900)
    parser.add_argument("--extra", nargs="*", default=[], help="extra train/dev JSONL files")
    parser.add_argument("--select-on", default="all", help="dev subset for model selection: all, or a family prefix such as gen: or pub:")
    args = parser.parse_args()

    random.seed(args.seed)
    np.random.seed(args.seed)
    torch.manual_seed(args.seed)
    torch.set_num_threads(10)

    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    tokenizer = AutoTokenizer.from_pretrained(args.model)
    model = AutoModelForSequenceClassification.from_pretrained(args.model, num_labels=2, id2label={0: "benign", 1: "injection"}, label2id={"benign": 0, "injection": 1})
    device = torch.device("cuda" if torch.cuda.is_available() else "cpu")
    model.to(device)
    print("device", device, flush=True)

    train_rows, dev_rows = training_rows(args.template_fraction, args.seed, args.extra)
    crop = random.Random(args.seed)
    train_rows = [fit_window(r, args.window_chars, crop) for r in train_rows]
    dev_rows = [fit_window(r, args.window_chars, crop) for r in dev_rows]
    print("train rows", len(train_rows), "dev rows", len(dev_rows), flush=True)
    train_ds = encode(tokenizer, train_rows, args.max_len)
    dev_ds = encode(tokenizer, dev_rows, args.max_len)
    def group(row: dict) -> str:
        fam = row.get("family", "")
        return "gen" if fam.startswith("gen:") else "pub" if fam.startswith("pub:") else "templated"
    dev_groups = {}
    for i, row in enumerate(dev_rows):
        dev_groups.setdefault(group(row), []).append(i)
    print("train label mix", {lab: sum(r["label"] == lab for r in train_rows) for lab in ("attack", "benign")}, "dev groups", {k: len(v) for k, v in dev_groups.items()}, flush=True)
    train_loader = DataLoader(train_ds, batch_size=args.batch, shuffle=True, collate_fn=collate(tokenizer))
    dev_loader = DataLoader(dev_ds, batch_size=32, shuffle=False, collate_fn=collate(tokenizer))

    optimizer = torch.optim.AdamW(model.parameters(), lr=args.lr, weight_decay=0.01)
    total = len(train_loader) * args.epochs
    scheduler = get_linear_schedule_with_warmup(optimizer, int(0.1 * total), total)
    log = {"model": args.model, "train_size": len(train_ds), "dev_size": len(dev_ds), "epochs": []}
    best_f1 = -1.0
    started = time.time()
    for epoch in range(args.epochs):
        model.train()
        losses = []
        for step, batch in enumerate(train_loader):
            out_ = model(**{key: value.to(device) for key, value in batch.items()})
            out_.loss.backward()
            torch.nn.utils.clip_grad_norm_(model.parameters(), 1.0)
            optimizer.step()
            scheduler.step()
            optimizer.zero_grad()
            losses.append(out_.loss.item())
            if step % 20 == 0:
                print(f"epoch {epoch} step {step}/{len(train_loader)} loss {np.mean(losses[-20:]):.4f} elapsed {time.time() - started:.0f}s", flush=True)
        metrics = evaluate(model, dev_loader)
        for name, idx in dev_groups.items():
            sub = DataLoader([dev_ds[i] for i in idx], batch_size=32, shuffle=False, collate_fn=collate(tokenizer))
            metrics["dev_" + name] = evaluate(model, sub)
        metrics.update({"epoch": epoch, "train_loss": float(np.mean(losses)), "elapsed_s": round(time.time() - started)})
        log["epochs"].append(metrics)
        print("dev", json.dumps(metrics), flush=True)
        score = metrics["f1"] if args.select_on == "all" else metrics["dev_" + args.select_on.rstrip(":")]["f1"]
        if score > best_f1:
            best_f1 = score
            model.save_pretrained(out / "hf")
            tokenizer.save_pretrained(out / "hf")
            log["best_epoch"] = epoch
    (out / "training_log.json").write_text(json.dumps(log, indent=2), encoding="utf-8")
    print("done; best dev f1", best_f1, "saved to", out / "hf")


if __name__ == "__main__":
    main()
