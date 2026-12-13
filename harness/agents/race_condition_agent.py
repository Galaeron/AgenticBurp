from .base_agent import BaseAgent
from harness.prompts import agent_prompt


class RaceConditionAgent(BaseAgent):
    """
    Race Condition Agent

    Detects endpoints whose behavior suggests a check and a
    subsequent action aren't atomic -- the classic time-of-check to
    time-of-use (TOCTOU) gap that lets an attacker send the same
    request many times in a tight burst and have more of them succeed
    than the business logic should allow (redeem a coupon twice, apply
    a discount code multiple times, withdraw more than the account
    balance, create more than one account with the same invite code).

    This was not named in either prior backlog for this project (the
    original handover's P1 list or the missing-agents analysis doc) --
    it's a finding from the later WSTG/PortSwigger coverage review,
    cross-checked against PortSwigger's own published topic list.
    """
    name = "race_condition"

    tactical_guide = agent_prompt("race_condition", "tactical_guide")

    specialty_prompt = agent_prompt("race_condition", "specialty")
