from .base_agent import BaseAgent
from harness.prompts import agent_prompt


class CommandInjectionAgent(BaseAgent):
    """Agent for detecting command injection and RCE vulnerabilities."""
    name = "command_injection"

    tactical_guide = agent_prompt("command_injection", "tactical_guide")

    specialty_prompt = agent_prompt("command_injection", "specialty")
