"""The assessment in the formats other tools and people read.

    junit        JUnit XML, for a pipeline (junit)
    defectdojo   DefectDojo's "Generic Findings Import" JSON (defectdojo)
    hackerone    a submission text per proven issue (submissions)
    bugcrowd     the same for Bugcrowd (submissions)
    compliance   proven issues and tested controls by standard (compliance)
    pdf          the Markdown report, printed (pdf)
    compliance-pdf  the compliance view, printed

Every format is made from report_generator.export_issues_for_host, the export the SARIF
document is made from, through `items.gather`. None decides again what is proven. Text of
the target is data in each of them: `items` holds the escaping they share. Nothing is sent
anywhere. `python -m harness.report_formats` writes one; GET /report/export serves one.
"""
