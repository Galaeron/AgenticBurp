from .base_agent import BaseAgent
from harness.prompts import agent_prompt


class GraphQLAgent(BaseAgent):
    """
    GraphQL API Security Agent
    
    Detects vulnerabilities specific to GraphQL APIs, which have unique
    attack surfaces not covered by traditional REST API testing.
    
    GraphQL adoption has exploded in 2026, with >80% of web traffic now
    using APIs. GraphQL introduces specific risks that require specialized
    detection.
    
    Coverage includes:
    - Introspection exposure (schema disclosure)
    - Broken Object-Level Authorization (BOLA/IDOR)
    - Broken Function-Level Authorization (BFLA)
    - Mass assignment / BOPLA vulnerabilities
    - Query depth and complexity DoS
    - Batched-query (bulk operation) abuse
    - CSRF on GraphQL endpoints
    - Field-suggestion information disclosure
    - GraphQL injection (SQLi/NoSQLi via resolvers)
    - Persisted-query allowlist bypass
    """
    name = "graphql"

    tactical_guide = agent_prompt("graphql", "tactical_guide")

    specialty_prompt = agent_prompt("graphql", "specialty")
