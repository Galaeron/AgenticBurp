"""Shared work through the real routes: who did what is kept, and nobody is overwritten in silence."""
from __future__ import annotations

import threading
import unittest

from harness import report_generator, store, team_accounts, team_work
from harness.testing_fixtures.fake_store import module_temp_store
from harness.testing_fixtures.team_world import ACME, BETA, NOBODY, SOON, TeamWorld, bearer

setUpModule, tearDownModule = module_temp_store()


class SharedWorkTests(TeamWorld, unittest.TestCase):
    def setUp(self):
        self.build_world()
        tina, token = team_accounts.add("tina", "tester", ["acme-2027"], SOON)
        self.tina_id, self.tina = tina.account_id, bearer(token)
        self.issue = self.issues(self.reader)[0]["issue_id"]

    def issues(self, headers, host=ACME):
        reply = self.client.get(f"/team/issues/{host}", headers=headers)
        self.assertEqual(reply.status_code, 200, reply.text)
        return reply.json()["issues"]

    def change(self, headers, version, host=ACME, issue=None, **body):
        return self.client.post(f"/team/issues/{host}/{issue or self.issue}", json={"expected_version": version, **body}, headers=headers)

    def read(self, headers=None):
        return self.client.get(f"/team/issues/{ACME}/{self.issue}", headers=headers or self.reader).json()

    def test_a_judgement_a_comment_and_an_assignment_carry_their_author(self):
        self.assertEqual(self.read()["work"], {"version": 0, "history": []})
        self.assertEqual(self.change(self.tester, 0, action="judge", verdict="agreed", text="seen by hand").json()["version"], 1)
        self.assertEqual(self.change(self.tina, 1, action="comment", text="call them").json()["version"], 2)
        self.assertEqual(self.change(self.owner, 2, action="assign", assignee=self.tina_id).json()["version"], 3)
        work = self.read()["work"]
        self.assertEqual((work["version"], work["verdict"], work["assignee"]["name"]), (3, "agreed", "tina"))
        self.assertEqual([(c["name"], c["action"], c["value"]) for c in work["history"]],
                         [("operator", "assign", "tina"), ("tina", "comment", "call them"), ("tom", "judge", "agreed: seen by hand")])
        self.assertEqual(self.issues(self.reader)[0]["work"]["verdict"], "agreed")

    def test_the_second_of_two_is_told_and_loses_nothing(self):
        self.assertEqual(self.change(self.tester, 0, action="judge", verdict="agreed").status_code, 200)
        late = self.change(self.tina, 0, action="judge", verdict="false_positive")
        self.assertEqual(late.status_code, 409)
        now = late.json()["detail"]["now"]
        self.assertEqual((now["version"], now["verdict"], now["last"]["name"]), (1, "agreed", "tom"))
        self.assertEqual(self.read()["work"]["verdict"], "agreed")
        self.assertEqual(self.change(self.tina, 1, action="judge", verdict="false_positive").status_code, 200)
        self.assertEqual([c["value"] for c in self.read()["work"]["history"]], ["false_positive", "agreed"])

    def test_of_many_at_the_same_moment_exactly_one_wins(self):
        codes, gate = [], threading.Barrier(8)

        def judge(n):
            gate.wait()
            codes.append(self.change((self.tester, self.tina)[n % 2], 0, action="comment", text=f"n{n}").status_code)
        threads = [threading.Thread(target=judge, args=(n,)) for n in range(8)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
        self.assertEqual(sorted(codes), [200] + [409] * 7)
        self.assertEqual(len(self.read()["work"]["history"]), 1)

    def test_what_is_refused(self):
        for headers, code in ((self.reader, 403), (self.beta, 403), ({}, 401)):
            self.assertEqual(self.change(headers, 0, action="comment", text="x").status_code, code)
        beta_issue = self.issues(self.beta, BETA)[0]["issue_id"]
        self.assertEqual(self.change(self.tester, 0, BETA, beta_issue, action="comment", text="x").status_code, 404)
        self.assertEqual(self.change(self.tester, 0, ACME, beta_issue, action="comment", text="x").status_code, 404)
        bob = next(a.account_id for a in team_accounts.accounts() if a.name == "bob")
        alice = next(a.account_id for a in team_accounts.accounts() if a.name == "alice")
        for body in ({"action": "judge", "verdict": "confirmed"}, {"action": "judge"}, {"action": "comment"}, {"action": "comment", "text": " \n"},
                     {"action": "comment", "text": "x" * 2001}, {"action": "assign", "assignee": bob}, {"action": "assign", "assignee": alice},
                     {"action": "assign", "assignee": "tina"}, {"action": "delete"}, {"action": "comment", "text": "x", "name": "tina"},
                     {"action": "comment", "text": "x", "expected_version": "0"}):
            with self.subTest(body=body):
                self.assertEqual(self.change(self.tester, 0, **body).status_code, 422)
        self.assertEqual(self.read()["work"]["version"], 0)

    def test_a_judgement_changes_no_finding_and_no_report(self):
        before = store.all_host_findings(f"https://{ACME}/")
        report = report_generator.generate_report_for_host(f"https://{ACME}/")
        self.change(self.tester, 0, action="judge", verdict="false_positive", text="NOT-IN-A-REPORT")
        self.assertEqual(store.all_host_findings(f"https://{ACME}/"), before)
        after = report_generator.generate_report_for_host(f"https://{ACME}/")
        self.assertNotIn("NOT-IN-A-REPORT", after)
        self.assertEqual(len(after), len(report))

    def test_a_secret_or_a_control_character_in_a_comment_is_not_kept(self):
        self.change(self.tester, 0, action="comment", text="Authorization: Bearer abcdef0123456789abcdef\nx\x1b[2J\u202eend")
        value = self.read()["work"]["history"][0]["value"]
        for bad in ("abcdef0123456789", "\x1b", "\u202e"):
            self.assertNotIn(bad, value)
        self.assertIn("end", value)

    def test_a_new_account_of_an_old_name_is_told_apart(self):
        self.change(self.owner, 0, action="assign", assignee=self.tina_id)
        team_accounts.revoke("tina")
        again = team_accounts.add("tina", "tester", ["acme-2027"], SOON)[0]
        work, people = self.read()["work"], self.read()["people"]
        self.assertEqual(work["assignee"]["account"], self.tina_id)
        self.assertEqual([p["account"] for p in people if p["name"] == "tina"], [again.account_id])

    def test_two_who_dismiss_or_take_back_the_same_finding(self):
        body = {"fingerprint": self.ids[ACME]["fingerprint"], "reason": "first"}
        self.assertEqual(self.client.post("/findings/suppress", json=body, headers=self.tester).status_code, 200)
        late = self.client.post("/findings/suppress", json={**body, "reason": "second"}, headers=self.tina)
        self.assertEqual((late.status_code, late.json()["detail"]["now"]["last"]["value"]), (409, "first"))
        row = next(r for r in self.client.get("/findings/suppressions", headers=self.tina).json() if r["fingerprint"] == body["fingerprint"])
        self.assertEqual((row["reason"], row["version"], row["changed_by"]), ("first", 1, "tom"))
        address = f"/findings/suppress/{body['fingerprint']}"
        self.assertEqual(self.client.delete(address, headers=self.tina).status_code, 409)
        self.assertEqual(self.client.delete(address + "?expected_version=1", headers=self.tina).status_code, 200)
        self.assertEqual(self.client.delete(address + "?expected_version=2", headers=self.tina).status_code, 404)

    def test_two_who_merge_the_same_issue(self):
        merge = {"source_id": "one", "target_id": "two"}
        self.assertEqual(self.client.post(f"/issues/{ACME}/merge", json=merge, headers=self.tester).status_code, 200)
        self.assertEqual(self.client.post(f"/issues/{ACME}/merge", json={**merge, "target_id": "three"}, headers=self.tina).status_code, 409)
        self.assertEqual(store.all_issue_merges(ACME)["one"], "two")
        self.assertEqual(self.client.delete(f"/issues/{ACME}/merge/one?expected_version=1", headers=self.tina).status_code, 200)

    def test_a_change_that_fails_leaves_no_trace_of_itself(self):
        with self.assertRaises(RuntimeError), team_work.changing("issue", ACME, "i", "judge", "x", expected=0):
            raise RuntimeError
        self.assertEqual(team_work.of_object(ACME, "i"), {"version": 0, "history": []})

    def test_the_wipe_of_a_host_takes_its_shared_work(self):
        self.change(self.tester, 0, action="comment", text="x")
        self.server._WIPE_ENDPOINT_ENABLED = True
        reply = self.client.delete(f"/engagement/{ACME}/evidence", headers=self.owner)
        self.assertEqual((reply.status_code, reply.json()["wiped"]["team_work"]), (200, 1))
        self.assertEqual(team_work.of_host(ACME), {})

    def test_with_the_switch_off_nothing_of_it_is_there(self):
        self.server.settings.team.enabled = False
        for path in (f"/team/issues/{ACME}", f"/team/issues/{ACME}/{self.issue}", "/team/audit", "/team/audit/export"):
            self.assertEqual(self.client.get(path, headers=self.owner).status_code, 403)
        self.assertEqual(self.change(self.owner, 0, action="comment", text="x").status_code, 403)
        body = {"fingerprint": self.ids[NOBODY]["fingerprint"], "reason": "a"}
        for reason in ("a", "b"):   # the one operator dismisses twice, as before
            reply = self.client.post("/findings/suppress", json={**body, "reason": reason}, headers=self.owner)
            self.assertEqual(reply.json(), {"fingerprint": body["fingerprint"], "reason": reason, "suppressed": True})
        self.assertEqual(set(self.client.get("/findings/suppressions", headers=self.owner).json()[0]),
                         {"fingerprint", "reason", "suppressed_at"})


if __name__ == "__main__":
    unittest.main()
