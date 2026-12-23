"""Build the single-file Kaggle kernel (kernel/run.py) from job.py plus the shared prompt spec, then push with
`kaggle kernels push -p bench/v2/kaggle/kernel`. The kernel installs vLLM, writes job.py to disk and runs phases A, B, C
in separate processes. No secrets are embedded: only public prompt text and code."""

import base64
import json
import os
import re
from pathlib import Path

HERE = Path(__file__).resolve().parent
V2 = HERE.parent


def spec_source() -> str:
    gen = (V2 / "generate_training_data.py").read_text(encoding="utf-8")
    start = gen.index("LANGS = {")
    end = gen.index("def call(")
    check = (V2 / "label_check.py").read_text(encoding="utf-8")
    m = re.search(r'PROMPT = """(.*?)"""', check, flags=re.S)
    return "import json\nimport re\n" + gen[start:end] + '\nCHECK_PROMPT = """' + m.group(1) + '"""\n'


def main() -> None:
    job = spec_source() + "\n" + (HERE / "job.py").read_text(encoding="utf-8")
    compile(job, "job.py", "exec")
    payload = base64.b64encode(job.encode("utf-8")).decode()
    n_prompts = os.environ.get("N_PROMPTS", "400")
    phases = tuple(os.environ.get("PHASES", "A,B,C").split(","))
    sources = [s for s in os.environ.get("DATASETS", "").split(",") if s]
    # Steering knobs for gen() are forwarded into the kernel (no secrets live in GEN_* variables).
    passthrough = {k: v for k, v in os.environ.items() if k in ("GEN_LANG_WEIGHTS_JSON", "GEN_ATTACK_FRAC", "GEN_HARD_BENIGN_FRAC")}
    run = f'''import base64, os, subprocess, sys, time
subprocess.run([sys.executable, "-m", "pip", "install", "-q", "vllm"], check=True)
open("/kaggle/working/job.py", "w", encoding="utf-8").write(base64.b64decode("{payload}").decode("utf-8"))
env = dict(os.environ, N_PROMPTS="{n_prompts}", VLLM_WORKER_MULTIPROC_METHOD="spawn", **{passthrough!r})
for phase in {phases!r}:
    t = time.time()
    r = subprocess.run([sys.executable, "/kaggle/working/job.py", phase], env=env)
    print(f"phase {{phase}} exit {{r.returncode}} in {{time.time() - t:.0f}}s", flush=True)
    if r.returncode != 0:
        sys.exit(r.returncode)
os.remove("/kaggle/working/job.py")
'''
    out = HERE / "kernel"
    out.mkdir(exist_ok=True)
    (out / "run.py").write_text(run, encoding="utf-8")
    (out / "kernel-metadata.json").write_text(json.dumps({
        "id": "ramanpandey8340/agentshield-datagen", "title": "agentshield-datagen", "code_file": "run.py", "language": "python",
        "kernel_type": "script", "is_private": True, "enable_gpu": True, "enable_internet": True, "machine_shape": "NvidiaTeslaT4",
        "dataset_sources": sources, "competition_sources": [], "kernel_sources": []}, indent=2), encoding="utf-8")
    print("built", out / "run.py", len(run), "bytes")


if __name__ == "__main__":
    main()
