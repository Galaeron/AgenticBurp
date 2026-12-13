from .base_agent import BaseAgent
from harness.prompts import agent_prompt


class NosqlAgent(BaseAgent):
    """Agent for detecting NoSQL injection vulnerabilities."""
    name = "nosql"

    tactical_guide = agent_prompt("nosql", "tactical_guide")

    specialty_prompt = agent_prompt("nosql", "specialty")
