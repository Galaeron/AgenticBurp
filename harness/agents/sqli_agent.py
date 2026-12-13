from .base_agent import BaseAgent
from harness.prompts import agent_prompt


class SqliAgent(BaseAgent):
    name = "sqli"

    tactical_guide = agent_prompt("sqli", "tactical_guide")

    specialty_prompt = agent_prompt("sqli", "specialty")
