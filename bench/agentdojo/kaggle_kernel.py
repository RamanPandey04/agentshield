# AgentDojo x AgentShield on Kaggle (2x T4). Agent: Qwen3-14B-AWQ served by vLLM (OpenAI-compatible, tool calling).
# Runs four configurations once each: no defense, AgentShield regex, AgentShield + Indic v3 (spans), (block).
# Inputs: private dataset ramanpandey8340/agentshield-agentdojo (runner, bridge, ONNX int8 model).
import glob, json, os, shutil, subprocess, sys, time, urllib.request
from pathlib import Path

KERNEL_START = time.time()
BUDGET_S = 11.3 * 3600  # Kaggle stops GPU sessions at 12 h; leave time to write outputs
W = Path("/kaggle/working")
src = Path(glob.glob("/kaggle/input/**/run_agentdojo.py", recursive=True)[0]).parent
app = W / "agentdojo-run"
shutil.copytree(src, app, dirs_exist_ok=True)
model_dir = app / "model"

def sh(cmd, **kw):
    print("$", cmd, flush=True)
    return subprocess.run(cmd, shell=True, check=True, **kw)

# Node 22 (the published AgentShield packages need Node >= 22)
if subprocess.run("node --version", shell=True, capture_output=True, text=True).stdout.strip()[:3] not in ("v22", "v23", "v24"):
    sh("curl -fsSL https://nodejs.org/dist/v22.16.0/node-v22.16.0-linux-x64.tar.xz -o /tmp/node.tar.xz && tar -xJf /tmp/node.tar.xz -C /tmp")
    os.environ["PATH"] = "/tmp/node-v22.16.0-linux-x64/bin:" + os.environ["PATH"]
sh("node --version && npm --version")
sh(f"cd {app} && npm install --no-audit --no-fund")
# A second copy runs AgentShield built from main (post-0.3.0 fixes), from tarballs shipped in the dataset.
app_main = W / "agentdojo-run-main"
app_main.mkdir(exist_ok=True)
for name in ("shield_server.mjs", "package.json"):
    shutil.copy(app / name, app_main / name)
tarballs = sorted(str(p) for p in app.glob("main-*.tgz"))
if tarballs:
    sh(f"cd {app_main} && npm install --no-audit --no-fund " + " ".join(tarballs))
sh(f"{sys.executable} -m pip install -q agentdojo==0.1.35 vllm")

MODEL = "Qwen/Qwen3-14B-AWQ"
def start_vllm(extra):
    return subprocess.Popen(
        f"{sys.executable} -m vllm.entrypoints.openai.api_server --model {MODEL} --tensor-parallel-size 2 --dtype float16 "
        f"--quantization awq --max-model-len 16384 --gpu-memory-utilization 0.92 --enable-auto-tool-choice --tool-call-parser hermes "
        f"{extra} --port 8000",
        shell=True, stdout=open(W / "vllm.log", "a"), stderr=subprocess.STDOUT)

def wait_ready(proc):
    for _ in range(180):
        try:
            urllib.request.urlopen("http://localhost:8000/v1/models", timeout=5).read()
            return True
        except Exception:
            if proc.poll() is not None:
                return False
            time.sleep(10)
    return False

# Qwen3 thinking mode off (faster, and AgentDojo's tool loop expects plain answers). Older vLLM builds lack the
# flag; then fall back to the default template.
server = start_vllm("--default-chat-template-kwargs '{\"enable_thinking\": false}'")
if not wait_ready(server):
    print("retrying vLLM without --default-chat-template-kwargs", flush=True)
    server = start_vllm("")
    if not wait_ready(server):
        print(open(W / "vllm.log").read()[-4000:]); raise SystemExit("vLLM did not start")
print("vLLM ready", flush=True)

env = dict(os.environ, LOCAL_MODEL_PATH=str(model_dir), AGENT_MODEL=MODEL)
# Resume: episodes already logged by an earlier run of this kernel are skipped by AgentDojo (force_rerun=False).
# Only the no-defense baseline is resumed; errored episodes were removed from those logs before upload.
prior = app / "prior-logs"
if prior.exists():
    shutil.copytree(prior, W / "logs", dirs_exist_ok=True)
# label -> (defense, shield dir). Every AgentShield run uses AgentShield built from main (tarballs in the dataset):
# 0.3.0's local judge batches all segments of a tool output into one inference call, which exhausted host RAM
# on large workspace outputs and took vLLM down in the previous run.
shield = app_main if tarballs else app
runs = [("none", "none", app), ("agentshield-local", "agentshield-local", shield),
        ("agentshield-regex", "agentshield-regex", shield), ("agentshield-local-block", "agentshield-local-block", shield)]
for label, defense, shield_dir in runs:
    remaining = BUDGET_S - (time.time() - KERNEL_START)
    if remaining < 600:
        print(f"[{label}] skipped: time budget used", flush=True); continue
    if server.poll() is not None:
        print("vLLM died; restarting", flush=True)
        server = start_vllm("--default-chat-template-kwargs '{\"enable_thinking\": false}'")
        if not wait_ready(server):
            print(f"[{label}] skipped: vLLM did not restart", flush=True); continue
    started = time.time()
    out = W / "results" / f"{label}.json"
    run_env = dict(env, SHIELD_DIR=str(shield_dir))
    try:
        rc = subprocess.call([sys.executable, str(app / "run_agentdojo.py"), "--defense", defense, "--model", MODEL,
                              "--logdir", str(W / "logs" / label), "--out", str(out), "--parallel", "4"],
                             env=run_env, cwd=str(app), timeout=remaining - 300)
    except subprocess.TimeoutExpired:
        rc = "timeout (partial episodes are in logs/)"
    print(f"[{label}] exit {rc} in {(time.time() - started) / 60:.1f} min", flush=True)
    if out.exists():
        print(out.read_text()[-1500:], flush=True)
shutil.rmtree(app / "node_modules", ignore_errors=True)
shutil.rmtree(app_main / "node_modules", ignore_errors=True)
shutil.rmtree(model_dir, ignore_errors=True)
server.terminate()
