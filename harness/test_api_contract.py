"""REV-11: the harness API's OpenAPI document is committed, and the Burp extension is tested
against it.

`burp-extension/src/test/resources/harness-openapi.json` is FastAPI's OpenAPI document for
harness.server's app. This test fails when the served document drifts from the committed
one, so an API change also changes that file. The Java side (ApiContractTest) then checks
that every field the extension's models read is a property the server's schema declares:
Gson leaves a field the server stopped sending at its default without an error, which once
made every finding look unconfirmed in the Burp panel (AnalysisModels.Finding's note).

After an intended API change: `python -m harness.test_api_contract --write`, then run the
Java tests (burp-extension: ./gradlew test).
"""
from __future__ import annotations

import json
import sys
import unittest
from pathlib import Path

CONTRACT = (Path(__file__).resolve().parent.parent / "burp-extension" / "src" / "test"
            / "resources" / "harness-openapi.json")


def served_document() -> str:
    from harness import server
    return json.dumps(server.app.openapi(), indent=1, sort_keys=True) + "\n"


class ApiContractTest(unittest.TestCase):
    def test_committed_contract_matches_the_served_api(self):
        committed = CONTRACT.read_text(encoding="utf-8")
        served = served_document()
        if committed != served:
            old, new = json.loads(committed), json.loads(served)
            changed = sorted(
                {f"path {p}" for p in set(old["paths"]) ^ set(new["paths"])}
                | {f"schema {s}" for s in set(old["components"]["schemas"])
                   ^ set(new["components"]["schemas"])}
                | {f"schema {s}" for s in set(old["components"]["schemas"])
                   & set(new["components"]["schemas"])
                   if old["components"]["schemas"][s] != new["components"]["schemas"][s]})
            self.fail("the harness API changed; run `python -m harness.test_api_contract --write` "
                      "and the Burp extension's ApiContractTest. Changed: "
                      + (", ".join(changed[:20]) or "paths/operations"))

    def test_contract_names_the_models_the_extension_mirrors(self):
        schemas = json.loads(CONTRACT.read_text(encoding="utf-8"))["components"]["schemas"]
        for name in ("Finding", "HttpExchange", "AnalysisRequest", "AnalysisResponse", "TestPlan"):
            self.assertIn(name, schemas)


if __name__ == "__main__":
    if "--write" in sys.argv:
        CONTRACT.parent.mkdir(parents=True, exist_ok=True)
        CONTRACT.write_text(served_document(), encoding="utf-8")
        print(f"wrote {CONTRACT}")
    else:
        unittest.main()
