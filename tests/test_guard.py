import os
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import guard  # noqa: E402


def labels(text, path="f.txt"):
    return [f[2] for f in guard.scan_text(text, path)]


class TestDetection(unittest.TestCase):
    # Fake values are assembled at runtime so no scanner flags this file.
    def test_aws(self):
        self.assertIn("AWS access key", labels("k=" + "AKIA" + "Q" * 16))

    def test_github(self):
        self.assertIn("GitHub token", labels("ghp_" + "a1" * 18))

    def test_private_key(self):
        self.assertIn("Private key", labels("-----BEGIN RSA " + "PRIVATE KEY-----"))

    def test_db_url(self):
        self.assertIn("Database URL with password", labels("postgres://admin:" + "hunter2@db/x"))

    def test_email(self):
        self.assertIn("Email address", labels("jane" + "@" + "realshop.io"))

    def test_safe_email(self):
        self.assertEqual(labels("jane@example.com"), [])

    def test_reserved_domain_is_safe(self):
        self.assertEqual(labels("a@shop.example and b@site.test"), [])

    def test_card(self):
        self.assertIn("Possible card number", labels("4242 4242 " + "4242 4242"))

    def test_bad_luhn(self):
        self.assertEqual(labels("4242 4242 4242 4241"), [])

    def test_customer_csv(self):
        self.assertIn("Looks like personal records", labels("id;firstname;lastname;address_1\n", "c.csv"))

    def test_harmless_csv(self):
        self.assertEqual(labels("id,price,color\n", "p.csv"), [])

    def test_ignore(self):
        self.assertEqual(labels("AKIA" + "Q" * 16 + "  # unfooled:ignore"), [])

    def test_value_is_masked(self):
        key = "AKIA" + "Q" * 16
        self.assertNotIn(key, str(guard.scan_text(key, "f")))


class TestHistory(unittest.TestCase):
    def test_finds_deleted_file(self):
        with tempfile.TemporaryDirectory() as d:
            def git(*a):
                subprocess.run(["git", "-C", d, "-c", "user.name=t", "-c", "user.email=t@example.com",
                                "-c", "commit.gpgsign=false", "-c", "core.hooksPath=/dev/null", *a],
                               check=True, capture_output=True)
            git("init", "-q")
            p = os.path.join(d, "customers.csv")
            with open(p, "w") as f:
                f.write("firstname,lastname,address_1\nA,B,C\n")
            git("add", "."); git("commit", "-qm", "oops")
            git("rm", "-q", "customers.csv"); git("commit", "-qm", "deleted, all safe now?")
            self.assertEqual(guard.scan_path(d), [])
            self.assertTrue(guard.scan_history(d))


if __name__ == "__main__":
    unittest.main()
