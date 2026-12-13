from .base_agent import BaseAgent
from harness.prompts import agent_prompt


class WebCachePoisoningAgent(BaseAgent):
    """
    Web Cache Poisoning Agent

    Detects conditions that let an attacker cause a shared cache (CDN,
    reverse proxy, or the application's own cache layer) to store a
    malicious or attacker-controlled response and serve it to other
    users. This is distinct from ordinary CORS/reflection bugs because
    the payload only has to be sent ONCE -- every subsequent visitor
    who hits the cached URL gets the poisoned response for free.

    Coverage includes:
    - Unkeyed input reflected into the response (headers not part of
      the cache key: X-Forwarded-Host, X-Forwarded-Scheme,
      X-Forwarded-Port, X-Original-URL, Host)
    - Cacheable responses that vary based on unkeyed input
    - Web cache deception (sensitive/dynamic content served under a
      path that looks static and gets cached, e.g. /account/settings.css)
    - Fat GET / parameter cloaking where unkeyed query params change
      the response
    """
    name = "web_cache_poisoning"

    tactical_guide = agent_prompt("web_cache_poisoning", "tactical_guide")

    specialty_prompt = agent_prompt("web_cache_poisoning", "specialty")
