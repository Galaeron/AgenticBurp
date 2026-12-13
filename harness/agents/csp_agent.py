from .base_agent import BaseAgent
from harness.prompts import agent_prompt


class CspAgent(BaseAgent):
    """
    Content Security Policy / Clickjacking Agent

    Detects missing or weak Content-Security-Policy headers, and
    clickjacking exposure (framing protection). These are grouped in
    one agent because clickjacking protection IS a CSP directive
    (frame-ancestors) or its older equivalent (X-Frame-Options) --
    they're the same defensive mechanism viewed from two angles, not
    two unrelated checks.

    Coverage includes:
    - Missing or overly permissive CSP
    - unsafe-inline / unsafe-eval in script-src
    - Wildcard or overly broad source lists
    - Missing frame-ancestors / X-Frame-Options (clickjacking)
    - CSP present but not actually enforced (report-only without an
      enforcing companion policy)
    """
    name = "csp"

    # E8: CSP is judged from response headers, plus a possible
    # <meta http-equiv="Content-Security-Policy"> tag in the HTML head.
    # 2,500 characters covers a normal head; a meta CSP beyond it is still
    # excerpted (base_agent._SIGNAL_RE matches "http-equiv").
    input_body_chars = 2500

    tactical_guide = agent_prompt("csp", "tactical_guide")

    specialty_prompt = agent_prompt("csp", "specialty")
