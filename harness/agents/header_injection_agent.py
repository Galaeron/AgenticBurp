from .base_agent import BaseAgent
from harness.prompts import agent_prompt


class HeaderInjectionAgent(BaseAgent):
    """
    HTTP Header / CRLF Injection Agent

    Detects user-controlled input reaching an HTTP response header or
    an email header without proper sanitization -- classic CRLF/header
    injection. This agent deliberately covers BOTH targets (HTTP
    response headers and outbound email headers like To/Cc/Bcc/Subject)
    because they're the same underlying flaw: unsanitized
    newline-containing input reaching a header-structured output. The
    email-header variant (SMTP header injection) is what the harness's
    missing-agents analysis called "email security" -- covering it
    here, in the header-injection agent that actually matches the
    technique, rather than as a separate DNS/SPF-DKIM-DMARC-focused
    agent, since DNS mail-authentication records aren't something a
    captured HTTP exchange can show at all.
    """
    name = "header_injection"

    tactical_guide = agent_prompt("header_injection", "tactical_guide")

    specialty_prompt = agent_prompt("header_injection", "specialty")
