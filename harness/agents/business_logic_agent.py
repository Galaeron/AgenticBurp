from .base_agent import BaseAgent
from harness.prompts import agent_prompt


class BusinessLogicAgent(BaseAgent):
    name = "business_logic"

    tactical_guide = agent_prompt("business_logic", "tactical_guide")

    specialty_prompt = agent_prompt("business_logic", "specialty")
