from .base_agent import BaseAgent
from harness.prompts import agent_prompt
from harness.anomaly_detector import detector, Anomaly
from harness.models import Finding


def _lowercase_headers(headers) -> dict:
    """Header names folded to lowercase (HTTP field names are case-insensitive).
    Repeated names that differ only by case are combined, comma-separated."""
    folded: dict = {}
    for name, value in (headers or {}).items():
        key = str(name).lower()
        folded[key] = f"{folded[key]}, {value}" if key in folded else value
    return folded


def _with_normalised_headers(exchange):
    """A copy of the exchange whose request and response header names are all
    lowercase. The detector looks headers up by lowercase name, so a present
    ``X-Frame-Options`` was reported missing (code review 02 R23). Normalising
    once here, ahead of both profile update and detection, keeps the detector
    unchanged and leaves the caller's exchange untouched."""
    return exchange.model_copy(update={
        "request_headers": _lowercase_headers(exchange.request_headers),
        "response_headers": _lowercase_headers(exchange.response_headers),
    })


class AnomalyAgent(BaseAgent):
    """
    Agent for detecting unknown vulnerabilities through behavioral anomaly detection.
    
    This agent doesn't look for specific vulnerability patterns. Instead, it:
    1. Builds a baseline profile of normal application behavior
    2. Detects deviations from that baseline
    3. Clusters similar anomalies to identify new vulnerability classes
    4. Flags suspicious behavior that may indicate unknown vulnerabilities
    """
    name = "anomaly"

    tactical_guide = agent_prompt("anomaly", "tactical_guide")

    specialty_prompt = agent_prompt("anomaly", "specialty")

    def __init__(self, ollama, model: str, temperature: float = 0.1):
        super().__init__(ollama, model, temperature)
        # Initialize anomaly detector if not already done
        # The detector is a singleton that builds up over time
    
    async def run(self, exchange, max_body_chars: int, prior_context: str, ledger):
        """
        Run anomaly detection on an exchange.
        
        This overrides the base run method to use the anomaly detector.
        """
        exchange = _with_normalised_headers(exchange)

        # Update the detector's profile with this exchange
        detector.update_profile(exchange)
        
        # Detect anomalies
        anomalies = detector.detect_anomalies(exchange)
        
        # Convert anomalies to findings
        findings = detector.generate_findings(anomalies)
        
        # Return as an agent report
        from harness.models import AgentReport
        return AgentReport(
            agent=self.name,
            model=self.model,
            findings=findings,
            components=[],
            raw_error=None,
            prompt_version=""
        )
