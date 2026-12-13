from .base_agent import BaseAgent
from harness.prompts import agent_prompt


class SupplyChainAgent(BaseAgent):
    name = "supply_chain"

    tactical_guide = agent_prompt("supply_chain", "tactical_guide")

    specialty_prompt = agent_prompt("supply_chain", "specialty")
