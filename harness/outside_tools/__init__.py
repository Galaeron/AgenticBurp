"""Outside tools: other people's scanners, run in containers, whose reports are leads.

`contract` says what a tool is (an entry, its limits) and how a line of its report becomes
a lead; `readers` read the reports; `entries` lists the tools; `launch` runs one of them
through the run's own proxy; `stage` runs the ones that are switched on (`outside_tools` in
config.yaml, off as shipped) and hands their leads to the harness's checks.

Three rules hold for every tool. Its command line is built here, never by a model and never
from a report. Every request it makes passes the harness: scope, engagement terms, listed
logins, the traffic marker, the budget and the pace hold there, not in the tool's options.
And no tool confirms anything: a report is a claim, and an existing check decides.
"""
