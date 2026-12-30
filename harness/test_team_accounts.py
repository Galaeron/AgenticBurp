"""The accounts command: what is kept, what is printed, and when a token stops."""
from __future__ import annotations

import contextlib
import io
import os
import sqlite3
import unittest
from datetime import date, timedelta
from unittest.mock import patch

from harness import team_access, team_accounts
from harness.testing_fixtures.fake_store import temp_store
from harness.testing_fixtures.team_world import ACME, BETA, SOON


class AccountTests(unittest.TestCase):
    def setUp(self):
        temp_store(self)

    def run_command(self, *argv):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = team_accounts.main(list(argv))
        return code, out.getvalue(), err.getvalue()

    def test_the_token_is_printed_once_and_only_its_digest_is_kept(self):
        code, out, _ = self.run_command("add", "alice", "--role", "reader", "--client", "acme-2027", "--expires", SOON)
        self.assertEqual(code, 0)
        token = out.strip().rsplit(" ", 1)[-1]
        self.assertTrue(token.startswith("avt_") and len(token) >= 47, token)
        self.assertEqual(team_accounts.access_for(token).name, "alice")
        self.assertNotIn(token[4:].encode(), team_accounts.db_path().read_bytes())
        listed = self.run_command("list")[1]
        self.assertIn("alice  reader  acme-2027", listed)
        self.assertNotIn(token, listed)

    @unittest.skipIf(os.name == "nt", "POSIX file modes; Windows sets a DACL for the user alone")
    def test_the_file_is_the_operators_alone_and_is_refused_when_it_is_not(self):
        _, token = team_accounts.add("alice", "reader", ["acme-2027"], SOON)
        path = team_accounts.db_path()
        self.assertEqual(path.stat().st_mode & 0o777, 0o600)
        for mode in (0o644, 0o660, 0o606):
            path.chmod(mode)
            with self.assertRaises(PermissionError):
                team_accounts.access_for(token)
        path.chmod(0o600)
        moved = path.with_name("elsewhere.db")
        path.rename(moved)
        path.symlink_to(moved)
        with self.assertRaises(PermissionError):
            team_accounts.access_for(token)

    def test_revoke_and_renew_stop_the_old_token(self):
        _, first = team_accounts.add("alice", "reader", ["acme-2027"], SOON)
        _, second = team_accounts.renew("alice", SOON)
        self.assertIsNone(team_accounts.access_for(first))
        self.assertEqual(team_accounts.access_for(second).role, "reader")
        self.assertEqual(self.run_command("revoke", "alice")[0], 0)
        self.assertIsNone(team_accounts.access_for(second))
        self.assertEqual(self.run_command("revoke", "alice")[0], 2)

    def test_a_name_used_again_is_another_account(self):
        old, token = team_accounts.add("alice", "owner", [], SOON)
        team_accounts.revoke("alice")
        new, fresh = team_accounts.add("alice", "reader", ["beta-2027"], SOON)
        self.assertNotEqual(old.account_id, new.account_id)
        self.assertIsNone(team_accounts.access_for(token))
        access = team_accounts.access_for(fresh)
        self.assertEqual((access.role, access.clients), ("reader", frozenset({"beta-2027"})))

    def test_a_token_works_through_its_last_day_and_not_after(self):
        account, token = team_accounts.add("alice", "reader", ["acme-2027"], SOON)
        with patch.object(team_accounts, "_now", return_value=account.expires_at - 1):
            self.assertIsNotNone(team_accounts.access_for(token))
        with patch.object(team_accounts, "_now", return_value=account.expires_at):
            self.assertIsNone(team_accounts.access_for(token))

    def test_every_digest_is_compared_whatever_matched_first(self):
        tokens = [team_accounts.add(name, "reader", ["acme-2027"], SOON)[1] for name in ("a", "b", "c")]
        real = team_accounts.secrets.compare_digest
        with patch.object(team_accounts.secrets, "compare_digest", side_effect=real) as compared:
            self.assertEqual(team_accounts.access_for(tokens[0]).name, "a")
        self.assertEqual(compared.call_count, 3)

    def test_what_is_refused(self):
        late = (date.today() + timedelta(days=800)).isoformat()
        for argv in (("add", "../x", "--role", "reader", "--client", "a", "--expires", SOON),
                     ("add", "al\nice", "--role", "reader", "--client", "a", "--expires", SOON),
                     ("add", "Alice", "--role", "reader", "--client", "a", "--expires", SOON),
                     ("add", "alice", "--role", "reader", "--expires", SOON),
                     ("add", "alice", "--role", "reader", "--client", "../a", "--expires", SOON),
                     ("add", "alice", "--role", "reader", "--client", "a,b", "--expires", SOON),
                     ("add", "alice", "--role", "owner", "--client", "a", "--expires", SOON),
                     ("add", "alice", "--role", "reader", "--client", "a", "--expires", "2020-01-01"),
                     ("add", "alice", "--role", "reader", "--client", "a", "--expires", late),
                     ("add", "alice", "--role", "reader", "--client", "a", "--expires", "soon"),
                     ("renew", "alice", "--expires", SOON), ("assign", "a/b", "acme"), ("assign", ACME, "")):
            with self.subTest(argv=argv):
                code, out, err = self.run_command(*argv)
                self.assertEqual((code, out), (2, ""))
                self.assertIn("refused:", err)
        self.assertEqual(team_accounts.accounts(), [])

    def test_two_live_accounts_never_share_a_name(self):
        team_accounts.add("alice", "reader", ["acme-2027"], SOON)
        with self.assertRaises(team_accounts.TeamError):
            team_accounts.add("alice", "owner", [], SOON)
        with contextlib.closing(sqlite3.connect(team_accounts.db_path())) as conn, self.assertRaises(sqlite3.IntegrityError):
            conn.execute("INSERT INTO accounts SELECT 'other', name, role, clients, token_sha256, 0, 0, NULL, 0 FROM accounts")

    def test_a_host_belongs_to_one_client(self):
        self.assertEqual(team_accounts.assign(f"{ACME.upper()}:8443", "acme-2027"), "acme-2027")
        self.assertEqual(team_accounts.assign(ACME, "beta-2027", only_new=True), "acme-2027")
        self.assertEqual(team_accounts.client_of(f"https://{ACME}/x"), "acme-2027")
        self.assertEqual(team_accounts.client_of(BETA), "")
        self.assertTrue(team_accounts.unassign(ACME))
        self.assertEqual(team_accounts.hosts(), [])


class ListenTests(unittest.TestCase):
    def test_a_team_never_goes_with_listening_to_the_outside(self):
        from harness.config_model import ConfigError, build_config
        outside = {"server": {"host": "0.0.0.0", "auth_token": "t"}}
        build_config(outside)
        build_config({"team": {"enabled": True}})
        with self.assertRaisesRegex(ConfigError, "SSH tunnel"):
            build_config({**outside, "team": {"enabled": True}})

    def test_it_ships_off(self):
        from harness.config_model import build_config
        self.assertIs(build_config({}).typed.team.enabled, False)


class HostKeyTests(unittest.TestCase):
    def test_the_same_host_and_no_host(self):
        for text in ("App.Example", "app.example:443", "https://app.example/x?y", "wss://app.example:1/", "app.example."):
            self.assertEqual(team_access.host_key(text), "app.example", text)
        for text in ("fe80::1", "[fe80::1]", "[fe80::1]:8080", "http://[fe80::1]:1/"):
            self.assertEqual(team_access.host_key(text), "[fe80::1]", text)
        for text in ("::1", "[::1]:8080", "http://[::1]:1/", "127.0.0.1:3002", "LOCALHOST", "http://localhost:3002/", "localhost."):
            self.assertEqual(team_access.host_key(text), "localhost", text)
        for text in ("127.0.0.2", "localhost.example", "127.0.0.1.example"):
            self.assertNotEqual(team_access.host_key(text), "localhost", text)
        for text in ("", None, "a@b", "https://a@b/", "a\\b", "a b", "a\n", "a%2eb", "a/b", "ftp://a/", ".", "a:b", "é"):
            self.assertEqual(team_access.host_key(text), "", repr(text))

    def test_an_unassigned_host_is_nobodys_but_the_owners(self):
        reader = team_access.Access("1", "a", "reader", frozenset({"", "acme"}), {"x": "acme", "y": ""})
        self.assertEqual([reader.sees(h) for h in ("x", "y", "z", "")], [True, False, False, False])
        self.assertTrue(team_access.Access("2", "o", "owner").sees("z"))


if __name__ == "__main__":
    unittest.main()
