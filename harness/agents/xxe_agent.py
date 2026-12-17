from .base_agent import BaseAgent
from harness.prompts import agent_prompt


class XxeAgent(BaseAgent):
    """Agent for detecting XML External Entity (XXE) injection vulnerabilities."""
    name = "xxe"

    tactical_guide = agent_prompt("xxe", "tactical_guide")

    specialty_prompt = agent_prompt("xxe", "specialty")
