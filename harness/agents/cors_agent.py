from .base_agent import BaseAgent
from harness.prompts import agent_prompt


class CorsAgent(BaseAgent):
    """
    CORS (Cross-Origin Resource Sharing) Misconfiguration Agent
    
    Detects CORS misconfigurations that can lead to:
    - Account takeover via CSRF
    - Token theft via XSS
    - Internal network scanning
    - Data exfiltration
    
    CORS is #3 most reported vulnerability on HackerOne.
    Average payout: $1,500-$8,000
    
    Coverage includes:
    - Wildcard origin (Access-Control-Allow-Origin: *)
    - Null origin (Access-Control-Allow-Origin: null)
    - Credentials + wildcard origin
    - Missing Vary: Origin header
    - Preflight bypass (missing OPTIONS handling)
    - Cache-Control: no-store missing on sensitive endpoints
    - Allow-Headers: * with sensitive headers
    - Exposed sensitive headers in Allow-Headers
    """
    name = "cors"

    # E8: CORS is judged from response headers (Access-Control-*, Vary), so a
    # long HTML/JSON body adds prompt tokens without adding evidence. A
    # high-signal marker beyond this budget is still excerpted by _user_prompt.
    input_body_chars = 1500

    tactical_guide = agent_prompt("cors", "tactical_guide")

    specialty_prompt = agent_prompt("cors", "specialty")
