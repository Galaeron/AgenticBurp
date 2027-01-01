"""From a finding to a fix (P40), by commands of the operator only: `python -m harness.source_fix`.

changed        what a change of the source touches: routes, paths, and the checks to run again (change.py)
write          a model writes a patch for a confirmed finding with a known place; it is text beside the run's files (write.py)
try            the application before and after the patch, in a container without a network (sandbox.py, forms.py, judge.py)
pull-request   puts a patch that was proved into the one repository the settings name, after the operator typed yes (pull_request.py)

No run, model or agent calls any of this, and no file of the operator's source is changed.
"""
