"""AgentShield: a security gateway for AI agents (Python client).

    from agentshield import Shield, guarded_tool
    shield = Shield("https://your-gateway", os.environ["AGENTSHIELD_AGENT_KEY"])

    @guarded_tool(shield, session_id="user-42")
    def send_email(to: str, body: str) -> str: ...
"""

from .client import AgentShieldError, Shield, Verdict
from .guard import guarded_tool, run_guarded

__all__ = ["AgentShieldError", "Shield", "Verdict", "guarded_tool", "run_guarded"]
__version__ = "0.3.0"
