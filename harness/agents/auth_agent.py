from .base_agent import BaseAgent
from harness.prompts import agent_prompt


class AuthAgent(BaseAgent):
    name = "auth"

    tactical_guide = agent_prompt("auth", "tactical_guide")

    specialty_prompt = agent_prompt("auth", "specialty")
