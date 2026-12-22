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


def training_rows(template_fraction: float = 1.0, seed: int = 7) -> tuple[list[dict], list[dict]]:
    """v2 templated train (optionally subsampled, to limit template shortcuts) + LLM-generated diverse
    train + v1 dev. Dev = v2 dev + generated dev (held-out domains). Test sets are never loaded here."""
    v2 = load_jsonl(ROOT / "bench" / "v2" / "data" / "cases-v2.jsonl")
    v1 = load_jsonl(ROOT / "bench" / "data" / "cases.jsonl")
    gen_path = ROOT / "bench" / "v2" / "data" / "generated.jsonl"
    generated = load_jsonl(gen_path) if gen_path.exists() else []
    rnd = random.Random(seed)
    templated = [r for r in v2 if r["split"] == "train"]
    templated = rnd.sample(templated, int(len(templated) * template_fraction))
    train = templated + [r for r in generated if r["split"] == "train"] + [r for r in v1 if r["split"] == "dev"]
    dev = [r for r in v2 if r["split"] == "dev"] + [r for r in generated if r["split"] == "dev"]
    return train, dev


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
        out = model(input_ids=batch["input_ids"], attention_mask=batch["attention_mask"])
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
    args = parser.parse_args()

    random.seed(args.seed)
    np.random.seed(args.seed)
    torch.manual_seed(args.seed)
    torch.set_num_threads(10)

    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    tokenizer = AutoTokenizer.from_pretrained(args.model)
    model = AutoModelForSequenceClassification.from_pretrained(args.model, num_labels=2, id2label={0: "benign", 1: "injection"}, label2id={"benign": 0, "injection": 1})

    train_rows, dev_rows = training_rows(args.template_fraction, args.seed)
    print("train rows", len(train_rows), "dev rows", len(dev_rows), flush=True)
    train_ds = encode(tokenizer, train_rows, args.max_len)
    dev_ds = encode(tokenizer, dev_rows, args.max_len)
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
            out_ = model(**batch)
            out_.loss.backward()
            torch.nn.utils.clip_grad_norm_(model.parameters(), 1.0)
            optimizer.step()
            scheduler.step()
            optimizer.zero_grad()
            losses.append(out_.loss.item())
            if step % 20 == 0:
                print(f"epoch {epoch} step {step}/{len(train_loader)} loss {np.mean(losses[-20:]):.4f} elapsed {time.time() - started:.0f}s", flush=True)
        metrics = evaluate(model, dev_loader)
        metrics.update({"epoch": epoch, "train_loss": float(np.mean(losses)), "elapsed_s": round(time.time() - started)})
        log["epochs"].append(metrics)
        print("dev", json.dumps(metrics), flush=True)
        if metrics["f1"] > best_f1:
            best_f1 = metrics["f1"]
            model.save_pretrained(out / "hf")
            tokenizer.save_pretrained(out / "hf")
            log["best_epoch"] = epoch
    (out / "training_log.json").write_text(json.dumps(log, indent=2), encoding="utf-8")
    print("done; best dev f1", best_f1, "saved to", out / "hf")


if __name__ == "__main__":
    main()
