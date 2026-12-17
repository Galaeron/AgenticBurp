from .base_agent import BaseAgent
from harness.prompts import agent_prompt


class CsrfAgent(BaseAgent):
    """Agent for detecting Cross-Site Request Forgery vulnerabilities."""
    name = "csrf"

    tactical_guide = agent_prompt("csrf", "tactical_guide")

    specialty_prompt = agent_prompt("csrf", "specialty")
