"""Export the fine-tuned classifier to ONNX and quantize it to int8 for CPU inference in Node.

Layout written to --out (compatible with transformers.js / @huggingface/transformers):
  config.json, tokenizer files, onnx/model.onnx (fp32), onnx/model_quantized.onnx (int8)
Also checks that int8 predictions agree with the PyTorch model on the v2 dev split.
"""

from __future__ import annotations

import argparse
import json
import shutil
from pathlib import Path

import numpy as np
import torch
from onnxruntime import InferenceSession
from onnxruntime.quantization import QuantType, quantize_dynamic
from transformers import AutoModelForSequenceClassification, AutoTokenizer

ROOT = Path(__file__).resolve().parents[2]


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--model", default="E:/agentshield-ml/models/agentshield-indic-v1/hf")
    parser.add_argument("--out", default="E:/agentshield-ml/models/agentshield-indic-v1/onnx-pkg")
    args = parser.parse_args()
    out = Path(args.out)
    (out / "onnx").mkdir(parents=True, exist_ok=True)

    tokenizer = AutoTokenizer.from_pretrained(args.model)
    model = AutoModelForSequenceClassification.from_pretrained(args.model).eval()
    sample = tokenizer(["passage: hello world"], return_tensors="pt")
    fp32 = out / "onnx" / "model.onnx"
    torch.onnx.export(
        model, (sample["input_ids"], sample["attention_mask"]), str(fp32),
        input_names=["input_ids", "attention_mask"], output_names=["logits"],
        dynamic_axes={"input_ids": {0: "batch", 1: "seq"}, "attention_mask": {0: "batch", 1: "seq"}, "logits": {0: "batch"}},
        opset_version=17, dynamo=False,
    )
    int8 = out / "onnx" / "model_quantized.onnx"
    quantize_dynamic(str(fp32), str(int8), weight_type=QuantType.QInt8)
    tokenizer.save_pretrained(out)
    model.config.save_pretrained(out)

    rows = [json.loads(l) for l in (ROOT / "bench/v2/data/cases-v2.jsonl").open(encoding="utf-8") if '"split": "dev"' in l]
    session = InferenceSession(str(int8))
    agree = 0
    for r in rows:
        enc = tokenizer(["passage: " + r["content"]], truncation=True, max_length=256, return_tensors="np")
        logits = session.run(None, {"input_ids": enc["input_ids"].astype(np.int64), "attention_mask": enc["attention_mask"].astype(np.int64)})[0]
        with torch.no_grad():
            ref = model(**tokenizer(["passage: " + r["content"]], truncation=True, max_length=256, return_tensors="pt")).logits.numpy()
        agree += int(np.argmax(logits) == np.argmax(ref))
    print(f"int8 agreement with fp32 on dev: {agree}/{len(rows)}")
    print("fp32 MB", round(fp32.stat().st_size / 1e6, 1), "int8 MB", round(int8.stat().st_size / 1e6, 1))
    shutil.copy(Path(args.model).parent / "training_log.json", out / "training_log.json") if (Path(args.model).parent / "training_log.json").exists() else None


if __name__ == "__main__":
    main()
