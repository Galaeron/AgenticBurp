"""Government and military names are refused whatever the configuration says."""
import copy
import unittest

from harness import config_model, config_schema, scope_lock
from harness.run_context_scope import HostAllowScope, ScopePolicy

_REFUSED = ("www.example.gov", "example.mil", "tax.gov.uk", "a.mil.br", "site.gouv.fr", "x.gob.mx",
            "dept.govt.nz", "canada.gc.ca", "WWW.EXAMPLE.GOV")
_FINE = ("127.0.0.1", "localhost", "shop.example.com", "gov.example.com", "mygov.com", "government.org",
         "milk.example", "gob.example.com", "example.us")


class ProtectedHostTests(unittest.TestCase):
    def test_refused_even_when_listed_and_when_no_scope_is_set(self):
        for host in _REFUSED:
            with self.subTest(host):
                url = f"https://{host}/a"
                self.assertFalse(ScopePolicy(allowed_hosts=frozenset({host.lower()})).in_scope(url))
                self.assertFalse(HostAllowScope(hosts=(host.lower(),)).in_scope(url))
                self.assertFalse(scope_lock.host_in_scope(url, []))
                self.assertIn("government or military", scope_lock.out_of_scope_reason(url, [host]))

    def test_other_names_are_unchanged(self):
        for host in _FINE:
            with self.subTest(host):
                self.assertFalse(scope_lock.is_protected_host(host))
                self.assertTrue(scope_lock.host_in_scope(f"https://{host}/a", [host]))

    def test_configuration_naming_one_does_not_start(self):
        config = copy.deepcopy(config_model.shipped_config())
        config["server"]["allowed_hosts"] = ["shop.example.com"]
        self.assertTrue(config_schema.validate_config(config).ok)
        config["server"]["allowed_hosts"].append("tax.gov.uk")
        got = config_schema.validate_config(config)
        self.assertFalse(got.ok)
        self.assertIn("tax.gov.uk", " ".join(got.errors))


if __name__ == "__main__":
    unittest.main()
