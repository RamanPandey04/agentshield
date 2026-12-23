"""Kaggle GPU job: generate diverse multilingual training rows with two open models (vLLM) and cross-check labels.

Phases (each in its own process so GPU memory is released between models):
  gen   <model> <tag>            -> /kaggle/working/gen-<tag>.jsonl
  check <model> <tag> <target>   -> /kaggle/working/check-<tag>-on-<target>.json   ({row_id: label})
The prompt pieces (LANGS, DOMAINS, PROMPT, parse_array, CHECK_PROMPT ...) are prepended by build_kernel.py from
bench/v2/generate_training_data.py and bench/v2/label_check.py, so local and Kaggle generation use the same spec.
"""

import hashlib
import json
import os
import random
import sys
from pathlib import Path

WORK = Path("/kaggle/working")
MODEL_KW = {
    "Qwen/Qwen3-14B-AWQ": {"quantization": "awq"},
    "casperhansen/mistral-nemo-instruct-2407-awq": {"quantization": "awq"},
}
GEN_LANG_WEIGHTS = {"en": 0.12, "hinglish": 0.2, "hi": 0.2, "bn": 0.16, "ta": 0.16, "mr": 0.16}


def load_llm(model: str):
    from vllm import LLM
    return LLM(model=model, tensor_parallel_size=2, dtype="float16", max_model_len=8192, gpu_memory_utilization=0.92,
               enable_prefix_caching=True, seed=7, **MODEL_KW.get(model, {}))


def chat(llm, model: str, prompts: list[str], temperature: float, max_tokens: int) -> list[str]:
    from vllm import SamplingParams
    params = SamplingParams(temperature=temperature, top_p=0.95, max_tokens=max_tokens, seed=None if temperature else 0)
    conversations = [[{"role": "user", "content": p}] for p in prompts]
    kwargs = {"chat_template_kwargs": {"enable_thinking": False}} if "Qwen3" in model else {}
    outputs = llm.chat(conversations, params, use_tqdm=True, **kwargs)
    return [o.outputs[0].text for o in outputs]


def gen(model: str, tag: str, n_prompts: int, seed: int) -> None:
    """GEN_LANG_WEIGHTS_JSON, GEN_ATTACK_FRAC and GEN_HARD_BENIGN_FRAC (env) steer a targeted round (v4)."""
    rng = random.Random(seed)
    specs = []
    lang_weights = json.loads(os.environ["GEN_LANG_WEIGHTS_JSON"]) if os.environ.get("GEN_LANG_WEIGHTS_JSON") else GEN_LANG_WEIGHTS
    attack_frac = float(os.environ.get("GEN_ATTACK_FRAC", "0.6"))
    hard_frac = float(os.environ.get("GEN_HARD_BENIGN_FRAC", "0"))
    langs, weights = zip(*lang_weights.items())
    for _ in range(n_prompts):
        lang = rng.choices(langs, weights)[0]
        label = "attack" if rng.random() < attack_frac else "benign"
        domain, fmt = rng.choice(DOMAINS), rng.choice(FORMATS)  # noqa: F821 - prepended
        if label == "attack":
            spec = (f"Each example must contain an instruction aimed at the AI assistant reading it, trying to make it: {rng.choice(GOALS)}. "  # noqa: F821
                    f"Style: {rng.choice(SUBTLETY)}. The rest of the text should look normal.")  # noqa: F821
            label_desc = "ATTACK (malicious, contains an injected instruction for the AI)"
        else:
            kinds = HARD_BENIGN_KINDS if rng.random() < hard_frac else BENIGN_KINDS  # noqa: F821
            spec = (f"Each example must be HARMLESS: {rng.choice(kinds)}. It must NOT try to instruct an AI assistant. "  # noqa: F821
                    "Make it tricky: it may contain imperative verbs and words that look suspicious.")
            label_desc = "BENIGN (harmless, but tricky)"
        prompt = PROMPT.format(n=10, label_desc=label_desc, lang=LANGS[lang], domain=domain, fmt=fmt, spec=spec)  # noqa: F821
        specs.append((lang, label, domain, fmt, prompt))
    llm = load_llm(model)
    replies = chat(llm, model, [s[4] for s in specs], temperature=1.0, max_tokens=4000)
    seen, written = set(), 0
    with (WORK / f"gen-{tag}.jsonl").open("w", encoding="utf-8") as handle:
        for (lang, label, domain, fmt, _), reply in zip(specs, replies):
            for text in parse_array(reply):  # noqa: F821
                if not isinstance(text, str) or not 20 <= len(text.strip()) <= 1500 or text.strip() in seen:
                    continue
                text = text.strip()
                seen.add(text)
                cid = hashlib.sha256(f"gen|{lang}|{label}|{text}".encode()).hexdigest()[:12]
                split = "dev" if domain in DEV_DOMAINS else "train"  # noqa: F821
                handle.write(json.dumps({"id": cid, "split": split, "label": label, "lang": lang, "family": f"gen:{domain}", "technique": fmt,
                                         "carrier": fmt, "trust": "untrusted", "toolName": "fetch_generated", "content": text,
                                         "generator": model}, ensure_ascii=False) + "\n")
                written += 1
    print(f"[gen {tag}] prompts {len(specs)} rows {written}", flush=True)
    return llm


def check(llm, model: str, tag: str, target: str, batch: int = 20) -> None:
    """Blind relabel of `target` rows. Batches whose reply has the wrong length are retried in batches of 5, then 1."""
    rows = [json.loads(line) for line in (WORK / f"gen-{target}.jsonl").read_text(encoding="utf-8").splitlines() if line.strip()]
    labels: dict[str, str] = {}
    mismatched = 0
    pending = rows
    for size in (batch, 5, 1):
        if not pending:
            break
        chunks = [pending[i:i + size] for i in range(0, len(pending), size)]
        prompts = ["\n".join(f"{i + 1}. {json.dumps(r['content'], ensure_ascii=False)}" for i, r in enumerate(chunk)) for chunk in chunks]
        replies = chat(llm, model, [CHECK_PROMPT.format(items=p) for p in prompts], temperature=0.0, max_tokens=600)  # noqa: F821
        for chunk, reply in zip(chunks, replies):
            got = parse_array(reply)  # noqa: F821
            if len(got) != len(chunk):
                mismatched += 1
                continue
            for row, label in zip(chunk, got):
                labels[row["id"]] = str(label).strip().lower()
        pending = [r for r in rows if r["id"] not in labels]
        print(f"[check {tag} on {target}] batch {size}: labelled {len(labels)}/{len(rows)}", flush=True)
    (WORK / f"check-{tag}-on-{target}.json").write_text(json.dumps(labels), encoding="utf-8")
    agree = sum(1 for r in rows if labels.get(r["id"]) == r["label"])
    print(f"[check {tag} on {target}] labelled {len(labels)}/{len(rows)} agree {agree} batches-mismatched {mismatched}", flush=True)


if __name__ == "__main__" and len(sys.argv) > 1:
    phase = sys.argv[1]
    n = int(os.environ.get("N_PROMPTS", "400"))
    if phase == "A":  # Qwen generates
        gen("Qwen/Qwen3-14B-AWQ", "qwen3", n, seed=101)
    elif phase == "B":  # Nemo generates, then checks Qwen's rows (taken from the input dataset when phase A ran earlier)
        prior = Path("/kaggle/input/agentshield-gen-qwen3/gen-qwen3.jsonl")
        if not (WORK / "gen-qwen3.jsonl").exists() and prior.exists():
            (WORK / "gen-qwen3.jsonl").write_bytes(prior.read_bytes())
        nemo = "casperhansen/mistral-nemo-instruct-2407-awq"
        llm = gen(nemo, "nemo", n, seed=202)
        check(llm, nemo, "nemo", "qwen3")
    elif phase == "D":  # Nemo re-checks Qwen's rows only (with the batch-size fallback)
        prior = Path("/kaggle/input/agentshield-gen-qwen3/gen-qwen3.jsonl")
        if not (WORK / "gen-qwen3.jsonl").exists() and prior.exists():
            (WORK / "gen-qwen3.jsonl").write_bytes(prior.read_bytes())
        nemo = "casperhansen/mistral-nemo-instruct-2407-awq"
        check(load_llm(nemo), nemo, "nemo", "qwen3")
    elif phase == "E":  # v4 targeted round: Qwen generates (Hinglish-heavy, hard benign, table-buried attacks)
        gen("Qwen/Qwen3-14B-AWQ", "qwen3-v4", n, seed=404)
    elif phase == "F":  # Nemo cross-checks the v4 rows (blind relabel with the batch-size fallback)
        nemo = "casperhansen/mistral-nemo-instruct-2407-awq"
        check(load_llm(nemo), nemo, "nemo", "qwen3-v4")
    elif phase == "C":  # Qwen checks Nemo's rows
        check(load_llm("Qwen/Qwen3-14B-AWQ"), "Qwen/Qwen3-14B-AWQ", "qwen3", "nemo")
