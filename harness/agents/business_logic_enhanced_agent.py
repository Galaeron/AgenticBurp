from .base_agent import BaseAgent
from harness.prompts import agent_prompt


class BusinessLogicEnhancedAgent(BaseAgent):
    """Enhanced agent for detecting business logic vulnerabilities."""
    name = "business_logic_enhanced"

    tactical_guide = agent_prompt("business_logic_enhanced", "tactical_guide")

    specialty_prompt = agent_prompt("business_logic_enhanced", "specialty")
