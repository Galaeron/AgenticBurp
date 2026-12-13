from .base_agent import BaseAgent
from harness.prompts import agent_prompt


class DeserializationAgent(BaseAgent):
    """
    Insecure Deserialization Agent

    Detects evidence that a request or response carries a serialized
    object (as opposed to plain data formats like JSON/XML) that the
    server might deserialize back into a live object -- the classic
    setup for remote code execution via a gadget chain if the
    deserializer isn't restricted to safe types.

    Like race_condition, this was not named in either prior backlog
    for this project -- it's a finding from the later WSTG/PortSwigger
    coverage review, cross-checked against PortSwigger's own topic
    list.
    """
    name = "deserialization"

    tactical_guide = agent_prompt("deserialization", "tactical_guide")

    specialty_prompt = agent_prompt("deserialization", "specialty")
