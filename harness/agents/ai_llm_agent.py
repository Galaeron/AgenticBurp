from .base_agent import BaseAgent
from harness.prompts import agent_prompt


class AiLlmAgent(BaseAgent):
    name = "ai_llm"

    tactical_guide = agent_prompt("ai_llm", "tactical_guide")

    specialty_prompt = agent_prompt("ai_llm", "specialty")
