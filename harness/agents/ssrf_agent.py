from .base_agent import BaseAgent
from harness.prompts import agent_prompt


class SsrfAgent(BaseAgent):
    name = "ssrf"

    tactical_guide = agent_prompt("ssrf", "tactical_guide")

    specialty_prompt = agent_prompt("ssrf", "specialty")
