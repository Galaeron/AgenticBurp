from .base_agent import BaseAgent
from harness.prompts import agent_prompt


class JwtAgent(BaseAgent):
    """Agent for detecting JWT and token-based authentication vulnerabilities."""
    name = "jwt"

    tactical_guide = agent_prompt("jwt", "tactical_guide")

    specialty_prompt = agent_prompt("jwt", "specialty")
