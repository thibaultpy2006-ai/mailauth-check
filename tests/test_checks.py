import base64
import json
import unittest
from contextlib import redirect_stderr, redirect_stdout
from io import StringIO

from mailauth_check.checks import DnsLookupError, analyze, check_dkim, check_dmarc, check_spf, normalize_domain
from mailauth_check.cli import main


def fake(zone):
    """Résolveur factice : aucun accès réseau dans les tests."""
    return lambda name: list(zone.get(name, []))


def severities(result):
    return [f.severity for f in result.findings]


def key_of(size):
    return base64.b64encode(bytes(size)).decode()


class SpfTests(unittest.TestCase):
    def test_strict_policy_with_one_include(self):
        zone = {
            "example.com": ["v=spf1 include:_spf.mail.test -all"],
            "_spf.mail.test": ["v=spf1 ip4:192.0.2.0/24 -all"],
        }
        result = check_spf("example.com", fake(zone))
        self.assertEqual(result.record, "v=spf1 include:_spf.mail.test -all")
        self.assertEqual(severities(result), ["ok", "ok"])

    def test_softfail_is_a_warning(self):
        result = check_spf("example.com", fake({"example.com": ["v=spf1 ip4:192.0.2.1 ~all"]}))
        self.assertIn("warning", severities(result))
        self.assertNotIn("critical", severities(result))

    def test_plus_all_and_bare_all_are_critical(self):
        for record in ("v=spf1 +all", "v=spf1 all"):
            result = check_spf("example.com", fake({"example.com": [record]}))
            self.assertIn("critical", severities(result), record)

    def test_missing_record(self):
        result = check_spf("example.com", fake({}))
        self.assertIsNone(result.record)
        self.assertEqual(severities(result), ["critical"])

    def test_multiple_records_are_critical(self):
        zone = {"example.com": ["v=spf1 -all", "v=spf1 ip4:192.0.2.1 -all"]}
        self.assertIn("critical", severities(check_spf("example.com", fake(zone))))

    def test_more_than_ten_lookups_is_critical(self):
        includes = " ".join(f"include:s{i}.test" for i in range(11))
        result = check_spf("example.com", fake({"example.com": [f"v=spf1 {includes} -all"]}))
        critical = [f.message for f in result.findings if f.severity == "critical"]
        self.assertEqual(len(critical), 1)
        self.assertIn("11", critical[0])

    def test_include_loop_terminates(self):
        zone = {
            "example.com": ["v=spf1 include:loop.test -all"],
            "loop.test": ["v=spf1 include:example.com -all"],
        }
        result = check_spf("example.com", fake(zone))
        self.assertNotIn("critical", severities(result))

    def test_ptr_is_flagged(self):
        result = check_spf("example.com", fake({"example.com": ["v=spf1 ptr -all"]}))
        self.assertIn("warning", severities(result))


class DmarcTests(unittest.TestCase):
    def run_dmarc(self, record):
        return check_dmarc("example.com", fake({"_dmarc.example.com": [record]}))

    def test_reject_with_reports_is_clean(self):
        result = self.run_dmarc("v=DMARC1; p=reject; rua=mailto:dmarc@example.com")
        self.assertEqual(severities(result), ["ok"])

    def test_none_and_quarantine_are_warnings(self):
        for policy in ("none", "quarantine"):
            result = self.run_dmarc(f"v=DMARC1; p={policy}; rua=mailto:dmarc@example.com")
            self.assertEqual(severities(result), ["warning"], policy)

    def test_missing_record(self):
        result = check_dmarc("example.com", fake({}))
        self.assertEqual(severities(result), ["critical"])

    def test_missing_policy_is_critical(self):
        result = self.run_dmarc("v=DMARC1; rua=mailto:dmarc@example.com")
        self.assertIn("critical", severities(result))

    def test_partial_percentage_is_a_warning(self):
        result = self.run_dmarc("v=DMARC1; p=reject; pct=50; rua=mailto:dmarc@example.com")
        self.assertIn("warning", severities(result))

    def test_unprotected_subdomains(self):
        result = self.run_dmarc("v=DMARC1; p=reject; sp=none; rua=mailto:dmarc@example.com")
        self.assertIn("warning", severities(result))

    def test_missing_rua_is_informational(self):
        self.assertIn("info", severities(self.run_dmarc("v=DMARC1; p=reject")))


class DkimTests(unittest.TestCase):
    def run_dkim(self, record, selector="default", selectors=None):
        zone = {f"{selector}._domainkey.example.com": [record]}
        return check_dkim("example.com", fake(zone), selectors)

    def test_strong_rsa_key(self):
        result = self.run_dkim(f"v=DKIM1; k=rsa; p={key_of(294)}")
        self.assertEqual(severities(result), ["ok"])

    def test_weak_rsa_key(self):
        result = self.run_dkim(f"v=DKIM1; k=rsa; p={key_of(162)}")
        self.assertEqual(severities(result), ["warning"])

    def test_revoked_key(self):
        # Révoquer un ancien sélecteur est normal ; c'est l'absence de toute clé active qui alerte.
        self.assertEqual(severities(self.run_dkim("v=DKIM1; p=")), ["info", "warning"])

    def test_ed25519_key(self):
        result = self.run_dkim(f"v=DKIM1; k=ed25519; p={key_of(32)}")
        self.assertEqual(severities(result), ["ok"])

    def test_no_selector_found_is_not_a_verdict(self):
        result = check_dkim("example.com", fake({}))
        self.assertIsNone(result.record)
        self.assertEqual(severities(result), ["info"])

    def test_custom_selector(self):
        result = self.run_dkim(f"v=DKIM1; p={key_of(294)}", selector="prod", selectors=("prod",))
        self.assertEqual(severities(result), ["ok"])


class DomainTests(unittest.TestCase):
    def test_normalization(self):
        self.assertEqual(normalize_domain("  Example.COM. "), "example.com")

    def test_invalid_names_are_rejected(self):
        for value in ("", "localhost", "exa mple.com", "-bad.com", "a_b.com"):
            with self.assertRaises(ValueError, msg=value):
                normalize_domain(value)

    def test_analyze_returns_three_checks(self):
        self.assertEqual([r.name for r in analyze("example.com", fake({}))], ["SPF", "DMARC", "DKIM"])


class DnsFailureTests(unittest.TestCase):
    """Une panne DNS ne doit jamais devenir un faux « aucun SPF / DMARC »."""

    @staticmethod
    def broken(names):
        def lookup(name):
            if name in names:
                raise DnsLookupError(f"timeout pour {name}")
            return []
        return lookup

    def test_spf_redirect_ignored_when_all_present(self):
        # RFC 7208 §6.1 : avec « all », redirect n'est pas évalué, donc pas compté.
        zone = {"example.com": ["v=spf1 " + " ".join(f"a:h{i}.example.com" for i in range(10))
                                + " -all redirect=other.example.com"],
                "other.example.com": ["v=spf1 include:x.example.com -all"]}
        self.assertNotIn("critical", severities(check_spf("example.com", fake(zone))))

    def test_dns_failure_on_domain_exits_2_without_verdict(self):
        out, err = StringIO(), StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = main(["example.com"], lookup=self.broken({"example.com"}))
        self.assertEqual(code, 2)
        self.assertNotIn("[CRIT]", out.getvalue())
        self.assertIn("DNS", err.getvalue())

    def test_dns_failure_on_one_dkim_selector_is_reported_not_fatal(self):
        result = check_dkim("example.com", self.broken({"google._domainkey.example.com"}))
        self.assertEqual(severities(result), ["info", "info"])
        self.assertIn("google", result.findings[0].message)


class CliTests(unittest.TestCase):
    GOOD_ZONE = {
        "example.com": ["v=spf1 ip4:192.0.2.1 -all"],
        "_dmarc.example.com": ["v=DMARC1; p=reject; rua=mailto:dmarc@example.com"],
    }

    def run_cli(self, argv, zone):
        out, err = StringIO(), StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = main(argv, lookup=fake(zone))
        return code, out.getvalue(), err.getvalue()

    def test_json_output_and_exit_code_ok(self):
        code, out, _ = self.run_cli(["example.com", "--json"], self.GOOD_ZONE)
        self.assertEqual(code, 0)
        self.assertEqual([c["name"] for c in json.loads(out)["example.com"]], ["SPF", "DMARC", "DKIM"])

    def test_exit_code_1_on_critical_finding(self):
        code, out, _ = self.run_cli(["example.com"], {})
        self.assertEqual(code, 1)
        self.assertIn("[CRIT]", out)

    def test_exit_code_2_on_invalid_domain(self):
        code, _, err = self.run_cli(["pas un domaine"], {})
        self.assertEqual(code, 2)
        self.assertIn("invalide", err)


if __name__ == "__main__":
    unittest.main()
