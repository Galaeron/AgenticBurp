from .base_agent import BaseAgent
from harness.prompts import agent_prompt


class IdorAgent(BaseAgent):
    name = "idor"

    tactical_guide = agent_prompt("idor", "tactical_guide")

    specialty_prompt = agent_prompt("idor", "specialty")
