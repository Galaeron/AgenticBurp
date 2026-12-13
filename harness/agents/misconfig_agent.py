from .base_agent import BaseAgent
from harness.prompts import agent_prompt


class MisconfigAgent(BaseAgent):
    name = "misconfig"

    tactical_guide = agent_prompt("misconfig", "tactical_guide")

    specialty_prompt = agent_prompt("misconfig", "specialty")
