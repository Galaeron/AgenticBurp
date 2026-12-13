from .base_agent import BaseAgent
from harness.prompts import agent_prompt


class RateLimitAgent(BaseAgent):
    name = "rate_limit"

    tactical_guide = agent_prompt("rate_limit", "tactical_guide")

    specialty_prompt = agent_prompt("rate_limit", "specialty")
