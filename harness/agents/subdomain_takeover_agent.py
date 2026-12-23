from .base_agent import BaseAgent
from harness.prompts import agent_prompt


class SubdomainTakeoverAgent(BaseAgent):
    """
    Subdomain Takeover Agent

    Detects dangling references to third-party services: a DNS record
    (typically CNAME) or an application-level link still points at a
    cloud service resource (GitHub Pages, S3 bucket, Heroku app,
    Azure endpoint, etc.) that has since been deleted or deregistered.
    An attacker who claims that same resource name on the still-active
    provider gains control of content served under the organization's
    own subdomain -- with all the trust (cookies, CSP allowances, CORS
    allowlisting, phishing credibility) that implies.

    This agent works from what a single HTTP exchange can show: an
    error page fingerprint from a decommissioned cloud service, a link
    or CNAME-like reference to a third-party subdomain in the response,
    or a response that itself looks like an "unclaimed resource" page.
    """
    name = "subdomain_takeover"

    tactical_guide = agent_prompt("subdomain_takeover", "tactical_guide")

    specialty_prompt = agent_prompt("subdomain_takeover", "specialty")
