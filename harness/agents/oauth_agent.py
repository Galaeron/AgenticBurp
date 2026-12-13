from .base_agent import BaseAgent
from harness.prompts import agent_prompt


class OAuthAgent(BaseAgent):
    """
    OAuth / OpenID Connect Security Agent

    Detects flaws in OAuth 2.0 / OIDC authorization flows visible from
    a single captured exchange: the authorization request, the
    redirect back from the authorization server, or the token
    exchange. Distinct from the generic `auth` agent, which covers
    session/authorization-boundary issues -- this agent is specific to
    the OAuth/OIDC protocol mechanics themselves.

    Coverage includes:
    - redirect_uri validation bypass (open redirect / auth code theft)
    - Missing or predictable state parameter (CSRF on the OAuth flow)
    - Missing PKCE on public/native clients
    - Authorization code or access token leakage via Referer, browser
      history, or logs (implicit flow, code-in-URL)
    - Scope escalation / over-broad scope grants
    - client_secret exposure in a public (browser/mobile) client
    """
    name = "oauth"

    tactical_guide = agent_prompt("oauth", "tactical_guide")

    specialty_prompt = agent_prompt("oauth", "specialty")
