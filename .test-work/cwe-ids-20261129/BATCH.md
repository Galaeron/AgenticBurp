# Batch: CWE identifiers on findings, issues and SARIF (2026-11-29)

## Problem
Findings map to WSTG ids (`harness/wstg_ids.py`, the coverage catalog) and OWASP categories in
scoring (`testing/score.py`), but no report, issue export or SARIF result carries a CWE id. A
ticketing or code-scanning consumer of `harness/sarif_adapter.py` gets no weakness taxonomy.

## Requirements
1. One authoritative table from the harness's canonical vulnerability classes
   (`harness/categories.py` `canonicalize`) to a CWE id and name (and, optionally, the OWASP Top
   10 2021 category). Use the CWE that names the weakness the class proves (e.g. SQL injection
   CWE-89, reflected/stored XSS CWE-79, IDOR/BOLA CWE-639, SSRF CWE-918, XXE CWE-611, JWT
   signature not verified CWE-347, open redirect CWE-601, CORS misconfiguration CWE-942, missing
   security header classes as appropriate). A class with no clear CWE maps to nothing, never a
   guess; a test lists every canonical class and fails if one is neither mapped nor explicitly
   unmapped.
2. The CWE reaches: the issue export (`report_generator`, issues API), the Markdown report, and
   SARIF (`sarif_adapter.py`: rule `properties.tags` with `external/cwe/cwe-<n>` and/or SARIF
   `taxa`/`relationships` to a CWE taxonomy, per SARIF 2.1.0). The class (not the model's label)
   decides the CWE (main's c1: identity and class come from the harness).
3. No change to verdicts, severity, dedup keys or fingerprints.
4. The four new classes of the parallel batches (JNDI lookup injection CWE-917, prototype pollution
   CWE-1321, SAML signature acceptance CWE-347) are added to the table if their canonical names
   exist; otherwise list them in HANDOFF for the orchestrator.

## Tests (each with a negative control)
- Every canonical class is mapped or explicitly unmapped.
- A finding of a mapped class carries its CWE in the issue export, the Markdown and the SARIF
  output; an unmapped class carries none; the model's free-text label does not change it.
- The SARIF output still validates against the project's existing SARIF checks.
