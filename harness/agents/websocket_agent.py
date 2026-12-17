from .base_agent import BaseAgent
from harness.prompts import agent_prompt


class WebsocketAgent(BaseAgent):
    """
    WebSocket Security Agent

    Detects security issues specific to WebSocket connections and
    messages. WebSockets bypass a lot of the security machinery that
    protects ordinary HTTP requests (SOP doesn't apply to the
    handshake the way CORS does, many WAFs don't inspect WebSocket
    frames the way they inspect HTTP bodies), so vulnerability classes
    that would be routine over HTTP take a different shape here.
    """
    name = "websocket"

    tactical_guide = agent_prompt("websocket", "tactical_guide")

    specialty_prompt = agent_prompt("websocket", "specialty")
