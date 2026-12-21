"""harness -- the agentic-AI-pentesting harness package.

The modules form an importable package with absolute `harness.*` imports
(never flat top-level `import store`), so the harness is pip-installable and its
namespace does not collide with the top level. Run the test suite from the repository root:

    python -m unittest discover -t . -s harness -p "test_*.py"
"""
from __future__ import annotations

__version__ = "0.1.0"
