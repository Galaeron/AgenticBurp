from .base_agent import BaseAgent
from harness.prompts import agent_prompt


class InfoDisclosureAgent(BaseAgent):
    """Agent for detecting information disclosure vulnerabilities."""
    name = "info_disclosure"

    tactical_guide = agent_prompt("info_disclosure", "tactical_guide")

    specialty_prompt = agent_prompt("info_disclosure", "specialty")
