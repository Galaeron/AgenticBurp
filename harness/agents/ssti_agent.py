from .base_agent import BaseAgent
from harness.prompts import agent_prompt


class SstiAgent(BaseAgent):
    """Agent for detecting Server-Side Template Injection vulnerabilities."""
    name = "ssti"

    tactical_guide = agent_prompt("ssti", "tactical_guide")

    specialty_prompt = agent_prompt("ssti", "specialty")
