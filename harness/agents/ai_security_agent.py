from .base_agent import BaseAgent
from harness.prompts import agent_prompt


class AISecurityAgent(BaseAgent):
    """
    AI/LLM Security Agent
    
    Detects vulnerabilities specific to AI/LLM-powered applications and agents.
    
    In 2026, AI adoption has exploded with 84% of developers using AI tools.
    This creates a new, critical attack surface that traditional security
    testing doesn't address.
    
    Key 2026 Context:
    - Prompt injection is the #1 AI security risk (OWASP LLM Top 10, Munich Re)
    - 73% of production enterprise AI deployments are vulnerable
    - Mass deployment of autonomous AI agents with tool access creates new risks
    - Real-world CVEs: CVE-2025-53773 (GitHub Copilot RCE, CVSS 9.6),
      CVE-2025-32711 (EchoLeak, CVSS 9.3), CVE-2026-24307 (Reprompt attack)
    
    Coverage includes:
    - Direct prompt injection
    - Indirect prompt injection
    - Training data poisoning indicators
    - Model inversion attempts
    - Insecure output handling
    - AI agent tool hijacking
    - AI plugin vulnerabilities
    - LLM-based code suggestions leading to injection
    """
    name = "ai_security"

    tactical_guide = agent_prompt("ai_security", "tactical_guide")

    specialty_prompt = agent_prompt("ai_security", "specialty")
