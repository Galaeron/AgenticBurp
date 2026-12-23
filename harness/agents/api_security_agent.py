from .base_agent import BaseAgent
from harness.prompts import agent_prompt


class ApiSecurityAgent(BaseAgent):
    """
    API Security Agent

    Detects API-specific issues that the general-purpose agents don't
    target even when they fire on the same endpoint: the OWASP API
    Security Top 10 concerns that are about API DESIGN, not about a
    specific injection point (mass assignment, excessive data
    exposure, lack of resource-consumption limits, missing API-level
    versioning/deprecation hygiene). idor/auth/sqli/etc. already fire
    on API endpoints just like any other endpoint -- this agent covers
    what's left over that's specific to APIs as a category.
    """
    name = "api_security"

    tactical_guide = agent_prompt("api_security", "tactical_guide")

    specialty_prompt = agent_prompt("api_security", "specialty")
