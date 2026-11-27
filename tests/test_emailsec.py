import unittest

from radix_mula.dnsclient import Message, ResourceRecord
from radix_mula.emailsec import (
    check_dkim,
    check_dmarc,
    check_mta_sts,
    check_spf,
    count_spf_lookups,
    evaluate,
)


class FakeResolver:
    """Serves TXT records from a dict instead of the network."""

    def __init__(self, txt):
        self.txt = txt

    def query(self, name, rtype):
        msg = Message(id=0, flags=0x8180)
        for val in self.txt.get(name, []):
            msg.answers.append(ResourceRecord(name, 16, 1, 300, val))
        return msg


class TestSPF(unittest.TestCase):
    def test_missing(self):
        self.assertEqual(check_spf(FakeResolver({}), "x.com").status, "fail")

    def test_hardfail(self):
        r = FakeResolver({"x.com": ["v=spf1 mx -all"]})
        c = check_spf(r, "x.com")
        self.assertEqual(c.status, "pass")
        self.assertIn("1 DNS lookup", c.detail)

    def test_softfail(self):
        r = FakeResolver({"x.com": ["v=spf1 ~all"]})
        self.assertEqual(check_spf(r, "x.com").status, "warn")

    def test_plus_all(self):
        r = FakeResolver({"x.com": ["v=spf1 +all"]})
        c = check_spf(r, "x.com")
        self.assertEqual(c.status, "fail")
        self.assertEqual(c.points, 0)

    def test_recursive_lookup_count(self):
        r = FakeResolver({
            "x.com": ["v=spf1 include:a.com include:b.com -all"],
            "a.com": ["v=spf1 a mx -all"],
            "b.com": ["v=spf1 include:a.com -all"],  # a.com already seen
        })
        # include a (1) + a,mx (2) + include b (1) + include a again (1, not recursed)
        self.assertEqual(count_spf_lookups(r, "x.com"), 5)

    def test_too_many_lookups(self):
        r = FakeResolver({"x.com": ["v=spf1 " + " ".join(["a"] * 11) + " -all"]})
        c = check_spf(r, "x.com")
        self.assertEqual(c.status, "fail")
        self.assertIn("EXCEEDS", c.detail)


class TestDMARC(unittest.TestCase):
    def test_reject(self):
        r = FakeResolver({"_dmarc.x.com": ["v=DMARC1; p=reject; rua=mailto:d@x.com"]})
        c = check_dmarc(r, "x.com")
        self.assertEqual(c.status, "pass")
        self.assertEqual(c.points, 35)

    def test_none(self):
        r = FakeResolver({"_dmarc.x.com": ["v=DMARC1; p=none"]})
        c = check_dmarc(r, "x.com")
        self.assertEqual(c.status, "warn")
        self.assertIn("p=none", c.detail)

    def test_missing(self):
        self.assertEqual(check_dmarc(FakeResolver({}), "x.com").status, "fail")


class TestDKIMAndMTASTS(unittest.TestCase):
    def test_dkim_found(self):
        r = FakeResolver({"google._domainkey.x.com": ["v=DKIM1; k=rsa; p=MIIB"]})
        c = check_dkim(r, "x.com")
        self.assertEqual(c.status, "pass")
        self.assertIn("google", c.detail)

    def test_dkim_custom_selector(self):
        r = FakeResolver({"zz9._domainkey.x.com": ["v=DKIM1; p=abc"]})
        self.assertEqual(check_dkim(r, "x.com", ["zz9"]).status, "pass")

    def test_mta_sts(self):
        r = FakeResolver({"_mta-sts.x.com": ["v=STSv1; id=2024"]})
        self.assertEqual(check_mta_sts(r, "x.com").status, "pass")
        self.assertEqual(check_mta_sts(FakeResolver({}), "x.com").status, "warn")


class TestGrade(unittest.TestCase):
    def test_full_marks_is_a(self):
        r = FakeResolver({
            "x.com": ["v=spf1 mx -all"],
            "_dmarc.x.com": ["v=DMARC1; p=reject; rua=mailto:a@x.com"],
            "default._domainkey.x.com": ["v=DKIM1; p=abc"],
            "_mta-sts.x.com": ["v=STSv1; id=1"],
        })
        rep = evaluate(r, "x.com")
        self.assertEqual(rep.score, rep.max_score)
        self.assertEqual(rep.grade, "A")

    def test_nothing_is_f(self):
        rep = evaluate(FakeResolver({}), "x.com")
        self.assertEqual(rep.grade, "F")


if __name__ == "__main__":
    unittest.main()
