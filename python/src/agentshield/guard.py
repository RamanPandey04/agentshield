"""Wrap any Python function used as an agent tool so every call goes through AgentShield."""

from __future__ import annotations

import functools
import inspect
import json
from typing import Any, Callable, Optional, TypeVar

from .client import AgentShieldError, Shield, Verdict

F = TypeVar("F", bound=Callable[..., Any])


def _to_text(value: Any) -> str:
    if isinstance(value, str):
        return value
    try:
        return json.dumps(value, ensure_ascii=False, default=str)
    except (TypeError, ValueError):
        return str(value)


def _restore(original: Any, safe_text: Optional[str]) -> Any:
    """Return the sanitised result in the shape the tool produced (JSON tools get JSON back)."""
    if safe_text is None:
        return original
    if isinstance(original, str):
        return safe_text
    try:
        return json.loads(safe_text)
    except ValueError:
        return safe_text


def run_guarded(
    shield: Shield,
    session_id: str,
    tool_name: str,
    fn: Callable[..., Any],
    kwargs: dict,
    *,
    trust: str = "untrusted",
    wait_for_approval: bool = True,
    approval_timeout: float = 300.0,
) -> Any:
    """Check the call, wait for a human if the policy asks for one, run the tool, scan its result."""
    verdict = shield.check_tool_call(session_id, tool_name, kwargs)
    if verdict.needs_approval:
        if not (wait_for_approval and verdict.approval_id and shield.wait_for_approval(verdict.approval_id, timeout=approval_timeout)):
            raise AgentShieldError(verdict, f"AgentShield: approval for {tool_name} was not granted")
        verdict = shield.check_tool_call(session_id, tool_name, kwargs, approval_id=verdict.approval_id)
    if not verdict.allowed:
        raise AgentShieldError(verdict, f"AgentShield blocked {tool_name}: {'; '.join(verdict.reasons) or verdict.decision}")
    result = fn(**kwargs)
    scanned: Verdict = shield.scan_tool_result(session_id, tool_name, _to_text(result), trust=trust)
    if scanned.blocked:
        raise AgentShieldError(scanned, f"AgentShield blocked the result of {tool_name}: {'; '.join(scanned.reasons) or 'block'}")
    return _restore(result, scanned.content)


def guarded_tool(shield: Shield, *, session_id: Callable[[], str] | str, name: Optional[str] = None, trust: str = "untrusted", wait_for_approval: bool = True) -> Callable[[F], F]:
    """Decorator: `@guarded_tool(shield, session_id="s1")` on a function whose keyword arguments are the tool args."""

    def decorate(fn: F) -> F:
        tool_name = name or fn.__name__
        signature = inspect.signature(fn)

        @functools.wraps(fn)
        def wrapper(*args: Any, **kwargs: Any) -> Any:
            bound = signature.bind(*args, **kwargs)
            bound.apply_defaults()
            sid = session_id() if callable(session_id) else session_id
            return run_guarded(shield, sid, tool_name, fn, dict(bound.arguments), trust=trust, wait_for_approval=wait_for_approval)

        return wrapper  # type: ignore[return-value]

    return decorate
