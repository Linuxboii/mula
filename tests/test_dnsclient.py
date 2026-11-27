import struct
import unittest

from radix_mula.dnsclient import (
    DNSError,
    build_query,
    decode_name,
    encode_name,
    parse_message,
)


def header(qid=0x1234, flags=0x8180, qd=1, an=0, ns=0, ar=0):
    return struct.pack(">HHHHHH", qid, flags, qd, an, ns, ar)


def rr(name_bytes, rtype, rdata, ttl=300):
    return name_bytes + struct.pack(">HHIH", rtype, 1, ttl, len(rdata)) + rdata


PTR_QNAME = b"\xc0\x0c"  # pointer to offset 12 (the question name)


class TestNameCoding(unittest.TestCase):
    def test_encode(self):
        self.assertEqual(encode_name("example.com"), b"\x07example\x03com\x00")
        self.assertEqual(encode_name("example.com."), b"\x07example\x03com\x00")
        self.assertEqual(encode_name(""), b"\x00")

    def test_encode_long_label(self):
        with self.assertRaises(DNSError):
            encode_name("a" * 64 + ".com")

    def test_decode_plain(self):
        data = b"\x03www\x07example\x03com\x00rest"
        name, off = decode_name(data, 0)
        self.assertEqual(name, "www.example.com")
        self.assertEqual(off, 17)

    def test_decode_compressed(self):
        # offset 0: example.com ; offset 13: "www" + pointer to 0
        data = b"\x07example\x03com\x00" + b"\x03www\xc0\x00"
        name, off = decode_name(data, 13)
        self.assertEqual(name, "www.example.com")
        self.assertEqual(off, 19)  # just past the 2-byte pointer

    def test_decode_loop(self):
        with self.assertRaises(DNSError):
            decode_name(b"\xc0\x00", 0)

    def test_decode_truncated(self):
        with self.assertRaises(DNSError):
            decode_name(b"\x05ab", 0)


class TestQuery(unittest.TestCase):
    def test_build_query_bytes(self):
        q = build_query("example.com", 1, qid=0xABCD)
        expected = (
            b"\xab\xcd\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00"
            b"\x07example\x03com\x00\x00\x01\x00\x01"
        )
        self.assertEqual(q, expected)

    def test_query_roundtrip_parses(self):
        msg = parse_message(build_query("a.b", 16, qid=7))
        self.assertEqual(msg.id, 7)
        self.assertEqual(msg.questions[0].name, "a.b")
        self.assertEqual(msg.questions[0].qtype, 16)


class TestResponseParsing(unittest.TestCase):
    def _response(self, qtype, answers):
        q = encode_name("example.com") + struct.pack(">HH", qtype, 1)
        return header(an=len(answers)) + q + b"".join(answers)

    def test_a_record(self):
        data = self._response(1, [rr(PTR_QNAME, 1, bytes([93, 184, 216, 34]))])
        msg = parse_message(data)
        self.assertEqual(msg.rcode_name, "NOERROR")
        self.assertEqual(msg.answers[0].name, "example.com")
        self.assertEqual(msg.answers[0].data, "93.184.216.34")
        self.assertEqual(msg.answers[0].ttl, 300)

    def test_aaaa_record(self):
        addr = bytes.fromhex("26062800022000010248189325c81946")
        msg = parse_message(self._response(28, [rr(PTR_QNAME, 28, addr)]))
        self.assertEqual(msg.answers[0].data, "2606:2800:220:1:248:1893:25c8:1946")

    def test_mx_with_compression(self):
        # exchange "mail" + pointer to example.com at offset 12
        rdata = struct.pack(">H", 10) + b"\x04mail\xc0\x0c"
        msg = parse_message(self._response(15, [rr(PTR_QNAME, 15, rdata)]))
        self.assertEqual(msg.answers[0].data, "10 mail.example.com")

    def test_null_mx(self):
        rdata = struct.pack(">H", 0) + b"\x00"
        msg = parse_message(self._response(15, [rr(PTR_QNAME, 15, rdata)]))
        self.assertEqual(msg.answers[0].data, "0 .")

    def test_txt_multi_chunk(self):
        rdata = b"\x07v=spf1 \x0binclude:x.y" + b"\x05 -all"
        msg = parse_message(self._response(16, [rr(PTR_QNAME, 16, rdata)]))
        self.assertEqual(msg.answers[0].data, "v=spf1 include:x.y -all")

    def test_soa(self):
        rdata = (b"\x02ns\xc0\x0c" + b"\x05admin\xc0\x0c"
                 + struct.pack(">IIIII", 2024010101, 7200, 3600, 1209600, 300))
        msg = parse_message(self._response(6, [rr(PTR_QNAME, 6, rdata)]))
        self.assertEqual(
            msg.answers[0].data,
            "ns.example.com admin.example.com 2024010101 7200 3600 1209600 300",
        )

    def test_caa(self):
        rdata = b"\x00\x05issue" + b"letsencrypt.org"
        msg = parse_message(self._response(257, [rr(PTR_QNAME, 257, rdata)]))
        self.assertEqual(msg.answers[0].data, '0 issue "letsencrypt.org"')

    def test_cname_and_multiple_answers(self):
        cname = rr(PTR_QNAME, 5, b"\x03cdn\xc0\x0c")
        a = rr(b"\x03cdn\xc0\x0c", 1, bytes([1, 2, 3, 4]))
        msg = parse_message(self._response(1, [cname, a]))
        self.assertEqual(msg.answers[0].data, "cdn.example.com")
        self.assertEqual(msg.answers[1].name, "cdn.example.com")
        self.assertEqual(msg.answers[1].data, "1.2.3.4")

    def test_nxdomain_and_truncated_flags(self):
        q = encode_name("nope.example") + struct.pack(">HH", 1, 1)
        msg = parse_message(header(flags=0x8383) + q)  # TC bit + rcode 3
        self.assertEqual(msg.rcode_name, "NXDOMAIN")
        self.assertTrue(msg.truncated)

    def test_short_message(self):
        with self.assertRaises(DNSError):
            parse_message(b"\x00\x01")


if __name__ == "__main__":
    unittest.main()
