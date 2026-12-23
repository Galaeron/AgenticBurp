from .base_agent import BaseAgent
from harness.prompts import agent_prompt


class CryptoAgent(BaseAgent):
    """
    Cryptography / Transport Security Agent

    Detects weak or missing cryptographic protections: insufficient
    transport-layer security, sensitive data sent unencrypted, weak or
    predictable tokens presented as if they were cryptographically
    random, and cryptographic material exposed where it shouldn't be.

    This is a confirmed gap (WSTG-09, "Testing for Weak Cryptography")
    identified independently by both the harness's own missing-agents
    analysis and a later WSTG coverage review -- no prior agent in
    this harness named cryptography as its focus.
    """
    name = "crypto"

    tactical_guide = agent_prompt("crypto", "tactical_guide")

    specialty_prompt = agent_prompt("crypto", "specialty")
