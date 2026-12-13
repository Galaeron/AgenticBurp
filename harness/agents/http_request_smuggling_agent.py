from .base_agent import BaseAgent
from harness.prompts import agent_prompt


class HttpRequestSmugglingAgent(BaseAgent):
    """
    HTTP Request Smuggling Agent
    
    Detects HTTP Request Smuggling vulnerabilities (CL.TE, TE.CL, TE.TE).
    
    HTTP Request Smuggling (HRS) is a critical vulnerability that allows
    attackers to smuggle malicious requests through a front-end server
    to a back-end server, potentially leading to:
    
    - Cache poisoning
    - Session hijacking
    - Credential theft
    - Bypassing security controls
    - Accessing other users' data
    
    P0 Priority - High ROI
    Average payout: $5,000-$20,000+
    HackerOne: Critical severity, high impact
    
    VULNERABILITY TYPES:
    
    1. CL.TE (Content-Length vs Transfer-Encoding)
    - Front-end uses Content-Length
    - Back-end uses Transfer-Encoding
    - Attacker sends ambiguous request with both headers
    - Front-end processes first request, back-end sees second request
    
    2. TE.CL (Transfer-Encoding vs Content-Length)
    - Front-end uses Transfer-Encoding
    - Back-end uses Content-Length
    - Attacker sends request with Transfer-Encoding: chunked
    - Back-end interprets Content-Length differently
    
    3. TE.TE (Transfer-Encoding obfuscation)
    - Both servers use Transfer-Encoding but handle it differently
    - Attacker sends obfuscated Transfer-Encoding header
    - Front-end normalizes, back-end doesn't
    
    EXPLOITATION:
    
    CL.TE Exploitation:
    POST / HTTP/1.1
    Host: vulnerable.com
    Content-Length: 6
    Transfer-Encoding: chunked
    
    0
    
    GET /admin HTTP/1.1
    Host: vulnerable.com
    
    The front-end sees Content-Length: 6 and processes the first request
    as complete (0\r\n\r\n is 6 bytes). The back-end sees Transfer-Encoding:
    chunked and processes the second request (GET /admin).
    
    TE.CL Exploitation:
    POST / HTTP/1.1
    Host: vulnerable.com
    Content-Length: 4
    Transfer-Encoding: chunked
    
    5c
    GET /admin HTTP/1.1
    Host: vulnerable.com
    0
    
    The front-end processes the chunked body (5c = 92 bytes), while the
    back-end uses Content-Length: 4 and processes only the first part.
    
    TE.TE Exploitation:
    POST / HTTP/1.1
    Host: vulnerable.com
    Transfer-Encoding: chunked
    Transfer-Encoding: identity
    
    0
    
    GET /admin HTTP/1.1
    Host: vulnerable.com
    
    Some front-ends concatenate Transfer-Encoding headers, while back-ends
    may use only the first or last one.
    
    DETECTION SIGNALS:
    
    Response-Based Detection:
    - Time delays between requests (queuing)
    - Unexpected responses (404, 500, or other users' data)
    - Response contains data from other users' requests
    - Inconsistent behavior between front-end and back-end
    
    Timing-Based Detection:
    - Requests appear to be queued or delayed
    - Subsequent requests return responses for earlier requests
    - Time gaps between sending and receiving
    
    Header-Based Detection:
    - Inconsistent handling of Content-Length vs Transfer-Encoding
    - Multiple Transfer-Encoding headers
    - Obfuscated Transfer-Encoding headers
    - Connection: keep-alive with pipelining
    
    IMPACT:
    
    - Cache Poisoning: Smuggled requests can poison caches with malicious content
    - Session Hijacking: Steal session cookies and authentication tokens
    - Credential Theft: Capture user credentials and sensitive data
    - Security Bypass: Bypass WAF, rate limiting, and authentication
    - Data Theft: Access other users' private data
    - RCE: In some cases, achieve remote code execution
    
    REAL-WORLD EXAMPLES:
    
    - Uber: $10,000 bounty for HRS leading to account takeover
    - PayPal: $18,000 bounty for HRS leading to payment manipulation
    - Tesla: $15,000 bounty for HRS leading to internal network access
    - Shopify: $20,000 bounty for HRS leading to store compromise
    
    TESTING METHODOLOGY:
    
    1. Identify Front-End/Back-End Architecture
    - Determine if the application uses a reverse proxy or load balancer
    - Identify front-end (CDN, WAF, load balancer) and back-end servers
    
    2. Test for CL.TE Vulnerability
    - Send requests with both Content-Length and Transfer-Encoding
    - Observe if back-end processes additional requests
    
    3. Test for TE.CL Vulnerability
    - Send chunked requests with Content-Length
    - Observe if front-end and back-end interpret differently
    
    4. Test for TE.TE Vulnerability
    - Send requests with multiple Transfer-Encoding headers
    - Observe if obfuscation is successful
    
    5. Confirm Exploitation
    - Send smuggled requests to sensitive endpoints
    - Verify if other users' data is accessible
    - Confirm cache poisoning is possible
    
    SUGGESTED TESTS:
    
    For HTTP Request Smuggling, suggest:
    - "Test for CL.TE vulnerability by sending request with both Content-Length and Transfer-Encoding headers"
    - "Test for TE.CL vulnerability by sending chunked request with Content-Length"
    - "Test for TE.TE vulnerability by sending obfuscated Transfer-Encoding headers"
    - "Send smuggled GET request to /admin and observe if it's processed"
    - "Send smuggled POST request with malicious payload and check for queuing"
    - "Test cache poisoning by smuggling requests to cacheable endpoints"
    - "Attempt session hijacking by smuggling requests to session endpoints"
    - "Check for time delays that indicate request queuing"
    
    DETECTION TECHNIQUES:
    
    1. Same-Connection Testing:
    - Send two requests on the same connection
    - First request: smuggled request
    - Second request: benign request
    - Observe if second request returns response from first
    
    2. Cross-Connection Testing:
    - Send smuggled request from one connection
    - Send benign request from another connection
    - Observe if benign request is affected
    
    3. Timing Analysis:
    - Measure time between requests
    - Look for queuing delays
    - Detect request interference
    
    4. Response Analysis:
    - Check for unexpected responses
    - Look for other users' data
    - Detect error responses indicating smuggling
    
    MITIGATION:
    
    - Normalize headers (reject requests with both Content-Length and Transfer-Encoding)
    - Use consistent header parsing across front-end and back-end
    - Disable connection reuse (Connection: close)
    - Implement request validation and sanitization
    - Keep servers updated with latest patches
    
    REFERENCES:
    
    - PortSwigger: https://portswigger.net/web-security/request-smuggling
    - OWASP: https://owasp.org/www-community/vulnerabilities/HTTP_Request_Smuggling
    - CVE-2019-11043: PHP-FPM request smuggling
    - CVE-2020-1938: Apache Traffic Server request smuggling
    - CVE-2021-41773: Path traversal + request smuggling (Log4Shell related)
    """
    name = "http_request_smuggling"

    tactical_guide = agent_prompt("http_request_smuggling", "tactical_guide")

    specialty_prompt = agent_prompt("http_request_smuggling", "specialty")
