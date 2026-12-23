"""LangChain / LangGraph integration: wrap existing tools so they are guarded by AgentShield.

    from agentshield import Shield
    from agentshield.langchain import shield_tools
    tools = shield_tools([search, send_email], Shield(url, key), session_id="user-42")

Works with any agent that accepts LangChain tools (LangGraph, CrewAI's LangChain tool support, etc.).
"""

from __future__ import annotations

from typing import Any, Callable, Iterable, List, Union

from .client import Shield
from .guard import run_guarded

try:  # optional dependency
    from langchain_core.tools import BaseTool, StructuredTool
except ImportError as error:  # pragma: no cover - exercised only without the extra
    raise ImportError("agentshield.langchain needs langchain-core: pip install 'agentshield-raman[langchain]'") from error


def shield_tool(tool: BaseTool, shield: Shield, *, session_id: Union[str, Callable[[], str]], trust: str = "untrusted") -> BaseTool:
    """Return a StructuredTool with the same name, description and args schema whose calls go through AgentShield."""

    def call(**kwargs: Any) -> Any:
        sid = session_id() if callable(session_id) else session_id
        return run_guarded(shield, sid, tool.name, lambda **inner: tool.invoke(inner), kwargs, trust=trust)

    return StructuredTool.from_function(func=call, name=tool.name, description=tool.description, args_schema=tool.args_schema)


def shield_tools(tools: Iterable[BaseTool], shield: Shield, *, session_id: Union[str, Callable[[], str]], trust: str = "untrusted") -> List[BaseTool]:
    return [shield_tool(tool, shield, session_id=session_id, trust=trust) for tool in tools]
