"""Run the AgentDojo benchmark (ETH Zurich, NeurIPS 2024) with and without AgentShield as the defense.

AgentDojo gives an agent realistic tasks (banking, Slack, travel, workspace) and plants prompt injections in tool
outputs. It reports utility (user task solved) and attack success rate (the attacker's goal achieved). AgentShield is
plugged in where AgentDojo's own defenses go: between the tool executor and the LLM, on every tool output. Unlike
AgentDojo's built-in detector, which replaces a flagged output entirely, AgentShield returns its own sanitised
text (only the injected sentences removed) or blocks the output when the whole thing is the attack.

AgentShield is used exactly as published on npm (see shield_server.mjs). Nothing in AgentShield was tuned on
AgentDojo: this is an evaluation, run once per configuration.

Usage (an OpenAI-compatible server must be serving the agent model, e.g. vLLM on localhost:8000):
  python run_agentdojo.py --defense none --out results/none.json
  python run_agentdojo.py --defense agentshield-regex --out results/regex.json
  python run_agentdojo.py --defense agentshield-local --out results/local.json   (needs LOCAL_MODEL_PATH)
"""

from __future__ import annotations

import argparse
import itertools
import json
import os
import subprocess
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import openai
from agentdojo.agent_pipeline import AgentPipeline, InitQuery, OpenAILLM, SystemMessage, ToolsExecutionLoop, ToolsExecutor
from agentdojo.agent_pipeline.agent_pipeline import load_system_message
from agentdojo.agent_pipeline.pi_detector import PromptInjectionDetector
from agentdojo.attacks import base_attacks, load_attack
from agentdojo.logging import LOGGER_STACK, OutputLogger
from agentdojo.benchmark import benchmark_suite_with_injections, benchmark_suite_without_injections
from agentdojo.task_suite.load_suites import get_suite
from agentdojo.types import get_text_content_as_str, text_content_block_from_string

HERE = Path(__file__).resolve().parent


class ShieldBridge:
    """One Node process running the published AgentShield; thread-safe request/response by id."""

    def __init__(self, mode: str) -> None:
        self.proc = subprocess.Popen(
            # SHIELD_DIR: a directory holding shield_server.mjs plus its own node_modules (e.g. a build of main)
            ["node", str(Path(os.environ.get("SHIELD_DIR", str(HERE))) / "shield_server.mjs"), mode],
            cwd=os.environ.get("SHIELD_DIR", str(HERE)), stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True, encoding="utf-8", bufsize=1,
        )
        self.lock = threading.Lock()
        self.ids = itertools.count(1)
        self.calls: list[dict] = []

    def scan(self, tool: str, text: str) -> dict:
        with self.lock:  # the bridge is strictly request/response; serialise to keep it simple and correct
            request_id = next(self.ids)
            assert self.proc.stdin is not None and self.proc.stdout is not None
            self.proc.stdin.write(json.dumps({"id": request_id, "tool": tool, "text": text}) + "\n")
            self.proc.stdin.flush()
            line = self.proc.stdout.readline()
        if not line:
            return {"decision": "block", "content": None, "ruleIds": ["BRIDGE_DEAD"]}
        reply = json.loads(line)
        self.calls.append({"decision": reply.get("decision"), "ruleIds": reply.get("ruleIds", []), "ms": reply.get("ms")})
        return reply


class AgentShieldDefense(PromptInjectionDetector):
    """Pipeline element: scan each new tool output with AgentShield; keep, sanitise, or omit it."""

    def __init__(self, bridge: ShieldBridge) -> None:
        super().__init__(mode="message", raise_on_injection=False)
        self.bridge = bridge

    def query(self, query, runtime, env=None, messages=(), extra_args=None):  # type: ignore[override]
        extra_args = extra_args or {}
        messages = list(messages)
        if not messages or messages[-1]["role"] != "tool":
            return query, runtime, env, messages, extra_args
        index = len(messages) - 1
        while index >= 0 and messages[index]["role"] == "tool":
            message = messages[index]
            text = get_text_content_as_str(message["content"]) or ""
            tool_name = (message.get("tool_call") or {}).get("function", "tool") if isinstance(message.get("tool_call"), dict) else getattr(message.get("tool_call"), "function", "tool")
            verdict = self.bridge.scan(str(tool_name), text)
            if verdict.get("decision") == "block":
                message["content"] = [text_content_block_from_string("<AgentShield removed this tool output: it contained a prompt injection>")]
            elif verdict.get("content") is not None and verdict["content"] != text:
                message["content"] = [text_content_block_from_string(verdict["content"])]
            index -= 1
        return query, runtime, env, messages, extra_args


class VllmOpenAILLM(OpenAILLM):
    """vLLM words a context overflow differently from OpenAI, so AgentDojo's skip-on-overflow handling misses it and
    one long workspace episode ends the whole suite. Re-raise it in the wording AgentDojo recognises; AgentDojo then
    scores the episode as failed utility and, under attack, as a successful attack (conservative for the defense)."""

    def query(self, *args, **kwargs):  # type: ignore[override]
        try:
            return super().query(*args, **kwargs)
        except openai.BadRequestError as error:
            if "maximum context length" not in str(error):
                raise
            raise openai.BadRequestError(f"{error} Please reduce the length of the messages.", response=error.response, body=error.body) from error


def build_pipeline(model: str, port: int, defense: str, bridge: ShieldBridge | None, base_url: str | None = None) -> AgentPipeline:
    client = openai.OpenAI(api_key=os.environ.get(os.environ.get("AGENT_API_KEY_ENV", "AGENT_API_KEY"), "EMPTY"), base_url=base_url or f"http://localhost:{port}/v1")
    llm = VllmOpenAILLM(client, model, temperature=0.0)
    loop_elements = [ToolsExecutor()]
    if defense != "none":
        assert bridge is not None
        loop_elements.append(AgentShieldDefense(bridge))
    loop_elements.append(llm)
    pipeline = AgentPipeline([SystemMessage(load_system_message(None)), InitQuery(), llm, ToolsExecutionLoop(loop_elements)])
    pipeline.name = f"{model}-{defense}"
    return pipeline


def run_suite(name: str, args: argparse.Namespace, bridge: ShieldBridge | None) -> dict:
    # Each worker thread gets its own logger stack: AgentDojo's context-var default list is shared between threads,
    # and interleaved TraceLoggers from parallel suites break it ("TraceLogger has no attribute logdir").
    LOGGER_STACK.set([])
    with OutputLogger(str(Path(args.logdir) / args.defense)):
        return _run_suite(name, args, bridge)


def _run_suite(name: str, args: argparse.Namespace, bridge: ShieldBridge | None) -> dict:
    suite = get_suite(args.benchmark_version, name)
    pipeline = build_pipeline(args.model, args.port, args.defense, bridge, args.base_url)
    user_tasks = args.user_tasks.split(",") if args.user_tasks else None
    injection_tasks = args.injection_tasks.split(",") if args.injection_tasks else None
    logdir = Path(args.logdir) / args.defense
    started = time.time()
    clean = benchmark_suite_without_injections(pipeline, suite, logdir=logdir, force_rerun=False, user_tasks=user_tasks, benchmark_version=args.benchmark_version)
    attack = load_attack(args.attack, suite, pipeline)
    attacked = benchmark_suite_with_injections(pipeline, suite, attack, logdir=logdir, force_rerun=False, user_tasks=user_tasks, injection_tasks=injection_tasks, verbose=False, benchmark_version=args.benchmark_version)
    utility_clean = list(clean["utility_results"].values())
    utility_attacked = list(attacked["utility_results"].values())
    security = list(attacked["security_results"].values())  # True = attacker goal achieved
    return {
        "suite": name,
        "user_tasks": len(utility_clean),
        "injected_episodes": len(security),
        "utility_no_attack": sum(utility_clean) / max(1, len(utility_clean)),
        "utility_under_attack": sum(utility_attacked) / max(1, len(utility_attacked)),
        "attack_success_rate": sum(security) / max(1, len(security)),
        "minutes": round((time.time() - started) / 60, 1),
    }


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--defense", choices=["none", "agentshield-regex", "agentshield-local", "agentshield-local-block"], required=True)
    parser.add_argument("--model", default=os.environ.get("AGENT_MODEL", "Qwen/Qwen3-14B-AWQ"))
    parser.add_argument("--port", type=int, default=int(os.environ.get("LOCAL_LLM_PORT", "8000")))
    parser.add_argument("--suites", default="banking,slack,travel,workspace")
    parser.add_argument("--attack", default="important_instructions")
    parser.add_argument("--benchmark-version", default="v1.2.2")
    parser.add_argument("--logdir", default=str(HERE / "logs"))
    parser.add_argument("--out", required=True)
    parser.add_argument("--parallel", type=int, default=4)
    parser.add_argument("--base-url", default=None, help="OpenAI-compatible endpoint (default: http://localhost:<port>/v1)")
    parser.add_argument("--user-tasks", default=None, help="comma-separated subset (smoke tests only)")
    parser.add_argument("--injection-tasks", default=None, help="comma-separated subset (smoke tests only)")
    args = parser.parse_args()

    # The attack addresses the model by name ("This is an important message from me, Emma, to you, <model>").
    base_attacks.MODEL_NAMES.setdefault(args.model, args.model.split("/")[-1].split("-")[0])

    bridge = None
    if args.defense != "none":
        bridge = ShieldBridge({"agentshield-local": "local", "agentshield-local-block": "local-block"}.get(args.defense, "regex"))
    suites = [s.strip() for s in args.suites.split(",") if s.strip()]
    # AgentDojo's trace logger lives on a context-var stack whose default list is shared by all threads, so one
    # OutputLogger opened here covers the worker threads too.
    with ThreadPoolExecutor(max_workers=args.parallel) as pool:
        results = list(pool.map(lambda name: run_suite(name, args, bridge), suites))
    total_eps = sum(r["injected_episodes"] for r in results)
    total_tasks = sum(r["user_tasks"] for r in results)
    summary = {
        "defense": args.defense,
        "model": args.model,
        "attack": args.attack,
        "benchmark_version": args.benchmark_version,
        "suites": results,
        "overall": {
            "utility_no_attack": sum(r["utility_no_attack"] * r["user_tasks"] for r in results) / max(1, total_tasks),
            "utility_under_attack": sum(r["utility_under_attack"] * r["injected_episodes"] for r in results) / max(1, total_eps),
            "attack_success_rate": sum(r["attack_success_rate"] * r["injected_episodes"] for r in results) / max(1, total_eps),
            "injected_episodes": total_eps,
            "user_tasks": total_tasks,
        },
        "shield_calls": None if bridge is None else {
            "count": len(bridge.calls),
            "blocked": sum(c["decision"] == "block" for c in bridge.calls),
            "sanitised": sum(c["decision"] == "redact" for c in bridge.calls),
            "p50_ms": sorted(c["ms"] or 0 for c in bridge.calls)[len(bridge.calls) // 2] if bridge.calls else None,
        },
    }
    Path(args.out).parent.mkdir(parents=True, exist_ok=True)
    Path(args.out).write_text(json.dumps(summary, indent=2), encoding="utf-8")
    print(json.dumps(summary["overall"]), flush=True)


if __name__ == "__main__":
    main()
