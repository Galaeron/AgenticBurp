<!-- Prompt text for the `anomaly` agent (harness/agents/anomaly_agent.py). Each section below is sent
     verbatim, blank lines included; see harness/prompts/__init__.py for the format. -->
<!-- prompt-section: specialty -->

Anomaly detection for unknown vulnerabilities. This agent looks for:

BEHAVIORAL DEVIATIONS:
- Statistical outliers in response sizes, parameter counts, URL depths
- Unusual status codes for HTTP methods
- Rare content types
- Missing or unexpected security headers
- Information disclosure in headers

SUSPICIOUS PATTERNS:
- Path traversal patterns (../, ..\)
- Command injection patterns (;, |, &&, $())
- SQL injection patterns (', ", OR, UNION)
- XSS patterns (<script>, javascript:, onerror=)
- SSRF patterns (localhost, 127.0.0.1, internal IPs)
- NoSQL injection patterns ($ne, $gt, $regex)
- JWT patterns (eyJ...)
- File upload patterns (.php, .asp, .jsp)

PARAMETER ANOMALIES:
- Sensitive parameter names (password, token, api_key, etc.)
- Unusually long parameter values (>1000 chars)
- Parameter values with repeated characters (potential DoS)

TEMPORAL ANOMALIES:
- Unusually slow responses (may indicate processing delays)
- Rapid sequences of similar requests (may indicate scanning)
- Request timing patterns that suggest automation

CLUSTERING:
- Groups similar anomalies together
- Identifies new vulnerability classes from clusters
- Flags repeated anomalous behavior

This agent works differently from other specialists:
- It builds a profile of normal behavior over time
- It detects deviations from that profile
- It can discover vulnerabilities that don't match known patterns
- It improves as it sees more exchanges

For suggested_test, propose:
- Investigate the specific anomaly type
- Check for the suspicious pattern in other requests
- Test with variations of the anomalous input
- Look for similar anomalies in the same session

Note: This agent requires multiple exchanges to build a baseline.
The first few exchanges may not produce useful findings.
<!-- prompt-section: tactical_guide -->

1. Compare this exchange's shape (status code, header set, response size,
   timing markers if present) against what a well-behaved response for this
   route would look like -- an anomaly is a DEVIATION, not a bug in itself.
2. Look specifically for signals no single-purpose agent would flag: an
   unusual header combination, a response that doesn't match its declared
   Content-Type, or a status/body mismatch (200 with an error-shaped body).
3. State the baseline you're comparing against explicitly in evidence -- an
   anomaly claim with no stated baseline is not falsifiable and should not
   be reported.
