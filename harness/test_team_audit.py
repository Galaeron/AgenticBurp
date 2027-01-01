"""The audit log: every change and every refused try is in it, nothing else is, and no route changes it."""
from __future__ import annotations

import os
import unittest
from unittest.mock import patch

from harness import events_audit_chain, store, team_accounts, team_audit
from harness.server_team_table import OWNER, ROUTES
from harness.testing_fixtures.fake_store import module_temp_store
from harness.testing_fixtures.team_world import ACME, BETA, MARK, SOON, TeamWorld

setUpModule, tearDownModule = module_temp_store()


class AuditTests(TeamWorld, unittest.TestCase):
    def setUp(self):
        self.build_world()
        fresh = patch.object(team_audit, "REFUSED", team_audit.RefusedTries())
        fresh.start()
        self.addCleanup(fresh.stop)
        self.before = team_audit.newest(2000)["total"]

    def rows(self, most=50):
        return team_audit.newest(most)["entries"]

    def text(self):
        return team_audit.export().decode()

    def test_a_change_is_one_row_with_name_role_action_object_time_and_end(self):
        body = {"fingerprint": self.ids[ACME]["fingerprint"], "reason": "SECRET-REASON"}
        self.client.post("/findings/suppress", json=body, headers=self.tester)
        row = self.rows()[0]
        self.assertEqual((row["name"], row["role"], row["action"], row["outcome"], row["status"], row["refused"]),
                         ("tom", "tester", "POST /findings/suppress", "done", 200, False))
        self.assertRegex(row["at"], r"^20\d\d-\d\d-\d\dT")
        self.client.post(f"/issues/{ACME}/merge", json={"source_id": "a", "target_id": "b"}, headers=self.owner)
        row = self.rows()[0]
        self.assertEqual((row["name"], row["role"], row["object"]["host"]), ("operator", "owner", ACME))
        self.assertNotIn("SECRET-REASON", self.text())
        self.assertEqual(team_audit.newest(2000)["total"], self.before + 4)     # a begin and an end each

    def test_a_read_that_is_allowed_is_not_written(self):
        for path in ("/ui/api/runs", f"/engagement/{ACME}", f"/report?url=https://{ACME}/"):
            self.assertEqual(self.client.get(path, headers=self.reader).status_code, 200)
        self.assertEqual(team_audit.newest(2000)["total"], self.before)

    def test_every_kind_of_refusal_is_written(self):
        cases = ((self.reader, "GET", f"/engagement/{BETA}", 404, "alice"), (self.reader, "POST", "/settings", 403, "alice"),
                 (self.reader, "GET", f"/ui/api/runs/{self.ids[BETA]['job_id']}", 404, "alice"),
                 (self.tester, "DELETE", f"/findings/suppress/{self.ids[BETA]['dismissed']}", 404, "tom"),
                 ({"Authorization": "Bearer avt_wrong"}, "GET", "/ui/api/runs", 401, "unknown"), ({}, "GET", "/ui/api/runs", 401, "unknown"))
        for headers, method, path, status, name in cases:
            with self.subTest(path=path, name=name):
                self.assertEqual(self.client.request(method, path, headers=headers).status_code, status)
                row = self.rows()[0]
                self.assertEqual((row["name"], row["outcome"], row["status"]), (name, "refused", status))
        self.assertNotIn("avt_", self.text())

    def test_names_tokens_and_line_breaks_in_an_address_are_not_written(self):
        token = self.reader["Authorization"][7:]
        for path in (f"/engagement/{token}", "/engagement/a%0A[2099-01-01]%20fake", "/engagement/%3Cscript%3E", f"/engagement/{BETA}?token={token}",
                     "/ui/api/runs/..%2F..%2Fx", f"/no/such/{token}"):
            self.assertIn(self.client.get(path, headers=self.reader).status_code, (404,), path)
        text = self.text()
        for bad in (token, "fake", "script", "avt_", "..", "no/such"):
            self.assertNotIn(bad, text)
        self.assertIn(team_audit.NOT_SHOWN, text)
        self.assertEqual(len(text.splitlines()), team_audit.newest()["total"])

    def test_no_text_of_the_target_is_in_it(self):
        self.client.post("/analyze", json={"exchange": {"url": f"https://{ACME}/SECRET-PATH", "method": "GET", "response_status": 200,
                                                        "response_body": "SECRET-BODY"}}, headers=self.tester)
        self.assertEqual(self.rows()[0]["object"], {"host": ACME})
        for bad in ("SECRET", *MARK.values()):
            self.assertNotIn(bad, self.text())

    def test_only_the_owner_reads_it_and_no_route_changes_it(self):
        for path in ("/team/audit", "/team/audit/export"):
            self.assertEqual(self.client.get(path, headers=self.reader).status_code, 403)
            self.assertEqual(self.client.get(path, headers=self.tester).status_code, 403)
            self.assertEqual(self.client.get(path, headers=self.owner).status_code, 200)
            for method in ("POST", "PUT", "PATCH", "DELETE"):
                self.assertEqual(self.client.request(method, path, headers=self.owner).status_code, 405)
        self.assertEqual({key: rule.role for key, rule in ROUTES.items() if "audit" in key[1]},
                         {("GET", "/team/audit"): OWNER, ("GET", "/team/audit/export"): OWNER})
        self.server._WIPE_ENDPOINT_ENABLED = True
        lines = self.text().splitlines()
        self.client.delete(f"/engagement/{ACME}/evidence", headers=self.owner)
        self.assertEqual(self.text().splitlines()[:len(lines)], lines)      # the wipe of a host leaves it

    def test_the_chain_shows_an_edited_line(self):
        self.client.post("/settings", json={}, headers=self.reader)
        page = self.client.get("/team/audit", headers=self.owner).json()
        self.assertTrue(page["chain_ok"], page["chain_errors"])
        exported = self.output / "copy.log"
        exported.write_bytes(self.client.get("/team/audit/export", headers=self.owner).content)
        self.assertTrue(events_audit_chain.verify(exported)["ok"])
        place = team_audit.path()
        place.write_text(place.read_text("utf-8").replace('"alice"', '"tom"'), "utf-8")
        self.assertFalse(self.client.get("/team/audit", headers=self.owner).json()["chain_ok"])

    def test_a_change_that_cannot_be_written_is_not_made(self):
        body = {"fingerprint": self.ids[ACME]["fingerprint"]}
        with patch.object(team_audit, "_append", side_effect=team_audit.AuditUnavailable("full")):
            self.assertEqual(self.client.post("/findings/suppress", json=body, headers=self.tester).status_code, 503)
            with self.assertRaises(OSError):
                team_accounts.add("ghost", "reader", ["acme-2027"], SOON)
            self.assertEqual(self.client.get(f"/engagement/{BETA}", headers=self.reader).status_code, 404)
        self.assertFalse(store.is_suppressed(body["fingerprint"]))
        self.assertNotIn("ghost", [a.name for a in team_accounts.accounts()])

    def test_the_operators_command_is_in_it(self):
        team_accounts.add("nina", "reader", ["acme-2027"], SOON)
        team_accounts.renew("nina", SOON)
        team_accounts.revoke("nina")
        team_accounts.assign("x.example", "acme-2027")
        self.assertEqual([(r["name"], r["action"]) for r in self.rows()[:4]],
                         [("operator", f"accounts {word}") for word in ("assign", "revoke", "renew", "add")])

    @unittest.skipIf(os.name == "nt", "POSIX file modes")
    def test_the_file_is_the_operators_alone(self):
        self.assertEqual(team_audit.path().stat().st_mode & 0o777, 0o600)
        self.assertEqual(team_audit.path().parent.stat().st_mode & 0o777, 0o700)

    def test_a_flood_of_refused_tries_is_counted_and_not_written_one_by_one(self):
        entry = {"name": "unknown", "account": "", "role": "", "action": "GET /x", "about": {}, "status": 401}
        tries = team_audit.RefusedTries()
        for _ in range(team_audit.REFUSED_A_MINUTE + 25):
            tries.add(at=0.0, **entry)
        tries.add(at=1.0, **{**entry, "name": "alice", "account": "a1"})    # somebody else is still written
        tries.add(at=61.0, **entry)
        self.assertEqual(team_audit.newest(2000)["total"], self.before + team_audit.REFUSED_A_MINUTE + 2)
        self.assertEqual(self.rows()[0]["not_written_before"], 25)


if __name__ == "__main__":
    unittest.main()
