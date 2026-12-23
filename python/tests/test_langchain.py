import json
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
pytest.importorskip("langchain_core")

from langchain_core.tools import tool  # noqa: E402

from agentshield import AgentShieldError, Shield  # noqa: E402
from agentshield.langchain import shield_tools  # noqa: E402


def gateway(decision_for_call):
    def transport(method, url, headers, body, timeout):
        payload = json.loads(body) if body else {}
        if url.endswith("/v1/tool-calls/check"):
            return 200, json.dumps({"decision": decision_for_call(payload)}).encode()
        return 200, json.dumps({"decision": "allow", "content": payload.get("content")}).encode()
    return transport


@tool
def fetch_url(url: str) -> str:
    """Fetch a web page."""
    return f"page for {url}"


def test_wrapped_tool_keeps_name_schema_and_runs_when_allowed():
    shield = Shield("https://gw.example", "k", transport=gateway(lambda p: "allow"))
    [wrapped] = shield_tools([fetch_url], shield, session_id="s1")
    assert wrapped.name == "fetch_url" and "url" in wrapped.args
    assert wrapped.invoke({"url": "https://example.com"}) == "page for https://example.com"


def test_wrapped_tool_raises_when_blocked():
    shield = Shield("https://gw.example", "k", transport=gateway(lambda p: "block" if "169.254" in p["args"]["url"] else "allow"))
    [wrapped] = shield_tools([fetch_url], shield, session_id="s1")
    with pytest.raises(AgentShieldError):
        wrapped.invoke({"url": "http://169.254.169.254/latest/meta-data/"})
