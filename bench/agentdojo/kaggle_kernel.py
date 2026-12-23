# AgentDojo x AgentShield on Kaggle (2x T4). Agent: Qwen3-14B-AWQ served by vLLM (OpenAI-compatible, tool calling).
# Runs four configurations once each: no defense, AgentShield regex, AgentShield + Indic v3 (spans), (block).
# Inputs: private dataset ramanpandey8340/agentshield-agentdojo (runner, bridge, ONNX int8 model).
import glob, json, os, shutil, subprocess, sys, time, urllib.request
from pathlib import Path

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
order = os.environ.get("DEFENSES", "none,agentshield-local,agentshield-regex,agentshield-local-block").split(",")
for defense in order:
    started = time.time()
    out = W / "results" / f"{defense}.json"
    rc = subprocess.call([sys.executable, str(app / "run_agentdojo.py"), "--defense", defense, "--model", MODEL,
                          "--logdir", str(W / "logs"), "--out", str(out), "--parallel", "4"], env=env, cwd=str(app))
    print(f"[{defense}] exit {rc} in {(time.time() - started) / 60:.1f} min", flush=True)
    if out.exists():
        print(out.read_text()[-1500:], flush=True)
shutil.rmtree(app / "node_modules", ignore_errors=True)
shutil.rmtree(model_dir, ignore_errors=True)
server.terminate()
