from .base_agent import BaseAgent
from harness.prompts import agent_prompt


class FileUploadAgent(BaseAgent):
    """Agent for detecting file upload and file handling vulnerabilities."""
    name = "file_upload"

    tactical_guide = agent_prompt("file_upload", "tactical_guide")

    specialty_prompt = agent_prompt("file_upload", "specialty")
