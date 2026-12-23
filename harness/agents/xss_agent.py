from .base_agent import BaseAgent
from harness.prompts import agent_prompt


class XssAgent(BaseAgent):
    name = "xss"

    tactical_guide = agent_prompt("xss", "tactical_guide")

    specialty_prompt = agent_prompt("xss", "specialty")
