# Kaggle GPU training script for AgentShield-Indic v3 (pushed with kernel-metadata id ramanpandey8340/agentshield-indic-train,
# dataset ramanpandey8340/agentshield-train-v3 = train/dev rows only + train_classifier.py). Selects on dev (gen:) only.
# AgentShield Indic v3 training on Kaggle T4. Uses only train/dev rows (test splits were stripped before upload).
import os, shutil, subprocess, sys, json, glob
from pathlib import Path
src = Path("/kaggle/input/agentshield-train-v3")
if not src.exists():
    src = Path(glob.glob("/kaggle/input/**/train_classifier.py", recursive=True)[0]).parent
repo = Path("/kaggle/working/repo")
(repo / "bench/data").mkdir(parents=True, exist_ok=True)
(repo / "bench/v2/data").mkdir(parents=True, exist_ok=True)
shutil.copy(src / "cases.jsonl", repo / "bench/data/cases.jsonl")
for f in ["cases-v2.jsonl", "generated.jsonl", "generated-v3.jsonl", "public-train.jsonl"]:
    shutil.copy(src / f, repo / "bench/v2/data" / f)
shutil.copy(src / "train_classifier.py", repo / "bench/v2/train_classifier.py")
extra = [str(repo / "bench/v2/data/generated-v3.jsonl"), str(repo / "bench/v2/data/public-train.jsonl")]
runs = [
    ("small", "intfloat/multilingual-e5-small", "3e-5"),
    ("base", "intfloat/multilingual-e5-base", "2e-5"),
]
for tag, model, lr in runs:
    cmd = [sys.executable, str(repo / "bench/v2/train_classifier.py"), "--model", model, "--out", f"/kaggle/working/v3-{tag}",
           "--epochs", "4", "--lr", lr, "--batch", "16", "--max-len", "256", "--template-fraction", "0.3",
           "--window-chars", "900", "--select-on", "gen:", "--extra", *extra]
    print("RUN", " ".join(cmd), flush=True)
    rc = subprocess.call(cmd)
    print(f"run {tag} exit {rc}", flush=True)
shutil.rmtree(repo)
