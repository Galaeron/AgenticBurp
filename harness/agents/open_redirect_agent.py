from .base_agent import BaseAgent
from harness.prompts import agent_prompt


class OpenRedirectAgent(BaseAgent):
    """Agent for detecting open redirect vulnerabilities."""
    name = "open_redirect"

    tactical_guide = agent_prompt("open_redirect", "tactical_guide")

    specialty_prompt = agent_prompt("open_redirect", "specialty")
