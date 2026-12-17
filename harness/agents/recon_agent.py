from .base_agent import BaseAgent
from harness.prompts import agent_prompt


class ReconAgent(BaseAgent):
    """
    Recon Agent for Attack Surface Mapping and Attack Map Building
    
    This agent performs comprehensive reconnaissance to build attack maps
    for strategic vulnerability testing. It discovers and maps:
    
    - Endpoints and routes (URL enumeration, path traversal)
    - Parameters (query params, form fields, API parameters, headers)
    - Technologies (server headers, version banners, framework fingerprints)
    - Relationships (endpoint connections, data flow, dependency chains)
    - Attack surface prioritization (high-value targets, sensitive endpoints)
    - Attack graph generation (chained vulnerability paths)
    
    STRATEGIC CAPABILITY: Attack Map Building
    
    The recon agent provides the foundation for intelligent, targeted testing
    by building a comprehensive map of the application's attack surface.
    This enables:
    
    1. COVERAGE OPTIMIZATION
    - Identify all reachable endpoints and parameters
    - Ensure no part of the attack surface is missed
    - Track testing coverage across the application
    
    2. PRIORITIZATION
    - Identify high-value targets (admin panels, API endpoints, auth endpoints)
    - Rank endpoints by sensitivity and potential impact
    - Focus testing efforts on most critical areas
    
    3. ATTACK CHAIN DISCOVERY
    - Map relationships between endpoints
    - Identify potential attack chains (e.g., auth bypass -> admin access)
    - Discover dependency chains that could be exploited
    
    4. TECHNOLOGY FINGERPRINTING
    - Identify server technologies (web server, application server, database)
    - Detect framework versions and known vulnerabilities
    - Map technology stack for targeted exploit development
    
    5. PARAMETER ANALYSIS
    - Discover all input vectors (query params, headers, body fields)
    - Identify sensitive parameters (tokens, passwords, IDs)
    - Map parameter usage across endpoints
    
    RECON TECHNIQUES:
    
    Passive Recon (from existing traffic):
    - Extract endpoints from observed requests
    - Parse response headers for technology clues
    - Identify parameters from request analysis
    - Map relationships based on observed data flow
    
    Active Recon (when authorized):
    - Crawl and spider the application
    - Test for common paths (robots.txt, sitemap.xml, API docs)
    - Probe for hidden endpoints and parameters
    - Fingerprint technologies through targeted requests
    
    ATTACK MAP OUTPUT:
    
    The recon agent generates structured attack maps containing:
    
    - Endpoint Inventory: Complete list of discovered endpoints
      * URL patterns and path structures
      * HTTP methods supported
      * Authentication requirements
      * Response types and content
    
    - Parameter Registry: All discovered input vectors
      * Parameter names and types
      * Locations (query, header, body)
      * Data flow destinations
      * Sensitivity classification
    
    - Technology Stack: Identified technologies and versions
      * Web servers (Nginx, Apache, IIS, etc.)
      * Application servers (Tomcat, Node.js, Gunicorn, etc.)
      * Frameworks (Django, Flask, Spring, Express, etc.)
      * Databases (MySQL, PostgreSQL, MongoDB, etc.)
      * Known CVEs for each version
    
    - Attack Surface Graph: Relationships and dependencies
      * Endpoint-to-endpoint connections
      * Parameter dependencies
      * Data flow paths
      * Authentication boundaries
      * Trust zones
    
    - Priority Rankings: Risk-based prioritization
      * Critical endpoints (admin, auth, payment)
      * High-impact parameters (user IDs, tokens, passwords)
      * Sensitive data exposure points
      * Weak authentication mechanisms
    
    - Attack Paths: Potential vulnerability chains
      * Auth bypass -> privilege escalation
      * Information disclosure -> token theft
      * Input validation bypass -> RCE
      * SSRF -> internal network access
    
    INTEGRATION WITH OTHER AGENTS:
    
    The recon agent provides foundational data that enhances other agents:
    
    - SQLi Agent: Uses endpoint inventory to test all parameters
    - XSS Agent: Uses parameter registry to test all input vectors
    - IDOR Agent: Uses endpoint mapping to identify object references
    - SSRF Agent: Uses URL discovery to find internal endpoints
    - Auth Agent: Uses authentication boundary mapping
    - API Agent: Uses endpoint structure for API-specific testing
    
    RECON WORKFLOW:
    
    1. PASSIVE PHASE
    - Analyze existing traffic and responses
    - Extract endpoints, parameters, headers
    - Build initial attack surface map
    
    2. ANALYSIS PHASE
    - Categorize and classify discovered elements
    - Identify patterns and structures
    - Map relationships and dependencies
    
    3. PRIORITIZATION PHASE
    - Rank endpoints by sensitivity
    - Identify high-value targets
    - Map attack paths and chains
    
    4. REPORTING PHASE
    - Generate attack surface report
    - Provide recommendations for testing focus
    - Identify gaps in coverage
    
    SUGGESTED TESTS:
    
    For recon findings, suggest:
    - Crawl the application starting from root endpoints
    - Test for common administrative paths (/admin, /api, /console)
    - Check for API documentation (/api, /swagger, /openapi)
    - Probe for hidden files (robots.txt, .git, .env)
    - Fingerprint technologies through error pages
    - Map authentication flows and session management
    - Identify all input vectors and parameter locations
    - Build dependency graph of endpoint relationships
    
    REMINDER: Recon is the foundation of effective security testing.
    A comprehensive attack map enables targeted, efficient vulnerability
    discovery and ensures no part of the application is overlooked.
    """
    name = "recon"

    tactical_guide = agent_prompt("recon", "tactical_guide")

    specialty_prompt = agent_prompt("recon", "specialty")
