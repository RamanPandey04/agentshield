"""HTTP client for the AgentShield gateway.

Standard library only (urllib), so it installs anywhere. Every method fails closed: if the gateway cannot be
reached or answers with an error, the returned Verdict blocks, because an agent must not act on a security check
that did not happen.
"""

from __future__ import annotations

import json
import time
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Mapping, Optional

Decision = str  # "allow" | "redact" | "block" | "require_approval"


@dataclass
class Verdict:
    """The gateway's answer. `content` is the safe text to use (sanitised result or answer) when present."""

    decision: Decision
    reasons: List[str] = field(default_factory=list)
    findings: List[Dict[str, Any]] = field(default_factory=list)
    score: float = 0.0
    content: Optional[str] = None
    approval_id: Optional[str] = None
    event_id: Optional[str] = None
    error: Optional[str] = None

    @property
    def allowed(self) -> bool:
        return self.decision in ("allow", "redact")

    @property
    def blocked(self) -> bool:
        return self.decision == "block"

    @property
    def needs_approval(self) -> bool:
        return self.decision == "require_approval"

    @classmethod
    def from_json(cls, body: Mapping[str, Any]) -> "Verdict":
        return cls(
            decision=str(body.get("decision", "block")),
            reasons=[str(item) for item in body.get("reasons", [])],
            findings=list(body.get("findings", [])),
            score=float(body.get("score", 0.0) or 0.0),
            content=body.get("content"),
            approval_id=body.get("approvalId"),
            event_id=body.get("eventId"),
        )

    @classmethod
    def failed(cls, message: str) -> "Verdict":
        return cls(decision="block", reasons=[message], score=1.0, error=message)


class AgentShieldError(RuntimeError):
    """Raised by the guard helpers when a call is blocked or an approval is denied."""

    def __init__(self, verdict: Verdict, message: Optional[str] = None) -> None:
        super().__init__(message or "; ".join(verdict.reasons) or verdict.decision)
        self.verdict = verdict


Transport = Callable[[str, str, Dict[str, str], Optional[bytes], float], "tuple[int, bytes]"]


def _urllib_transport(method: str, url: str, headers: Dict[str, str], body: Optional[bytes], timeout: float) -> "tuple[int, bytes]":
    request = urllib.request.Request(url, data=body, method=method, headers=headers)
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:  # noqa: S310 - URL is the configured gateway
            return response.status, response.read()
    except urllib.error.HTTPError as error:
        return error.code, error.read()


class Shield:
    """Client for one agent. `agent_key` is the agent's gateway key (keep it in an environment variable)."""

    def __init__(self, base_url: str, agent_key: str, *, timeout: float = 10.0, transport: Optional[Transport] = None) -> None:
        if not base_url.startswith(("https://", "http://")):
            raise ValueError("base_url must be an http(s) URL")
        self.base_url = base_url.rstrip("/")
        self._key = agent_key
        self.timeout = timeout
        self._transport = transport or _urllib_transport

    def __repr__(self) -> str:  # never print the key
        return f"Shield(base_url={self.base_url!r})"

    def _call(self, method: str, path: str, payload: Optional[Mapping[str, Any]] = None) -> Verdict:
        body = None if payload is None else json.dumps(payload).encode("utf-8")
        headers = {"Authorization": f"Bearer {self._key}", "Accept": "application/json"}
        if body is not None:
            headers["Content-Type"] = "application/json"
        try:
            status, raw = self._transport(method, self.base_url + path, headers, body, self.timeout)
        except Exception as error:  # network failure: fail closed
            return Verdict.failed(f"AgentShield gateway unreachable: {type(error).__name__}")
        try:
            data = json.loads(raw.decode("utf-8")) if raw else {}
        except ValueError:
            return Verdict.failed(f"AgentShield gateway returned invalid JSON (HTTP {status})")
        if status >= 400 or not isinstance(data, dict):
            code = data.get("error", {}).get("code") if isinstance(data, dict) and isinstance(data.get("error"), dict) else None
            return Verdict.failed(f"AgentShield gateway error HTTP {status}{' ' + str(code) if code else ''}")
        return Verdict.from_json(data)

    # --- checks -------------------------------------------------------------------------------------------------

    def check_tool_call(self, session_id: str, tool_name: str, args: Mapping[str, Any], *, approval_id: Optional[str] = None) -> Verdict:
        """Policy, argument guards, taint and kill switch, before the tool runs."""
        payload: Dict[str, Any] = {"sessionId": session_id, "toolName": tool_name, "args": dict(args)}
        if approval_id is not None:
            payload["approvalId"] = approval_id
        return self._call("POST", "/v1/tool-calls/check", payload)

    def scan_tool_result(self, session_id: str, tool_name: str, content: str, *, trust: str = "untrusted") -> Verdict:
        """Injection, hidden-text and PII scan of what a tool returned, before the model reads it."""
        return self._call("POST", "/v1/tool-results/scan", {"sessionId": session_id, "toolName": tool_name, "content": content, "trust": trust})

    def check_input(self, session_id: str, text: str) -> Verdict:
        """Direct jailbreak and context-flooding check of a user's message."""
        return self._call("POST", "/v1/inputs/check", {"sessionId": session_id, "text": text})

    def check_output(self, session_id: str, text: str, *, format: Optional[str] = None) -> Verdict:
        """Exfiltration-safe version of the agent's final answer, plus prompt/canary/decoy leak checks."""
        payload: Dict[str, Any] = {"sessionId": session_id, "text": text}
        if format is not None:
            payload["format"] = format
        return self._call("POST", "/v1/outputs/check", payload)

    def check_memory(self, session_id: str, text: str, *, source: str, trust: str, key: Optional[str] = None) -> Verdict:
        """Memory / RAG write check for persistent-instruction poisoning."""
        payload: Dict[str, Any] = {"sessionId": session_id, "text": text, "source": source, "trust": trust}
        if key is not None:
            payload["key"] = key
        return self._call("POST", "/v1/memory/check", payload)

    def approval_status(self, approval_id: str) -> str:
        """pending | approved | rejected | expired | consumed, or 'error' when it cannot be read."""
        try:
            status, raw = self._transport("GET", f"{self.base_url}/v1/approvals/{approval_id}", {"Authorization": f"Bearer {self._key}"}, None, self.timeout)
            data = json.loads(raw.decode("utf-8")) if raw else {}
        except Exception:
            return "error"
        return str(data.get("status", "error")) if status < 400 and isinstance(data, dict) else "error"

    def wait_for_approval(self, approval_id: str, *, timeout: float = 300.0, poll: float = 2.0, sleep: Callable[[float], None] = time.sleep) -> bool:
        """Block until a human approves (True) or rejects / it expires / times out (False)."""
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            status = self.approval_status(approval_id)
            if status == "approved":
                return True
            if status in ("rejected", "expired", "consumed"):
                return False
            sleep(poll)
        return False
