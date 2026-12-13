<!-- Text a family call adds around its members' own prompts (harness/agent_families.py).
     Each section is sent verbatim, blank lines included; see harness/prompts/__init__.py. -->
<!-- prompt-section: routing -->


You are covering MULTIPLE specialties in this single call. For EACH finding, set vulnerability_class to the SPECIFIC sub-specialty it belongs to (e.g. "sqli", "xss"), exactly as that specialty's own instructions below would have you name it -- never a combined or family-level label. Consider every specialty listed below independently; report findings across all of them, not just the first.
<!-- prompt-section: specialty_heading -->


--- Specialty: {{name}} ---
<!-- prompt-section: tactical_heading -->


Tactical guide for {{name}} (concrete steps to try on THIS exchange):
