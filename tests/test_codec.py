import struct
import unittest
from relaylab.codec import decode, message, stun, key_for


class CodecTests(unittest.TestCase):
    def setUp(self):
        self.msg = message(stun.Method.BINDING, attrs={"USERNAME": "abc"})
        self.raw = bytes(self.msg)

    def test_padding_and_transaction_id(self):
        self.assertEqual(len(self.raw), 28)
        self.assertEqual(decode(self.raw).transaction_id, self.msg.transaction_id)
        self.assertEqual(decode(self.raw).attributes["USERNAME"], "abc")

    def test_header_rejects_bad_cookie_top_bits_length(self):
        for offset in (0, 3, 4):
            data = bytearray(self.raw)
            data[offset] ^= 0x80 if offset == 0 else 1
            with self.subTest(offset=offset), self.assertRaises(ValueError):
                decode(bytes(data))

    def test_truncated_packets_and_tlv(self):
        for i in range(len(self.raw)):
            with self.subTest(length=i), self.assertRaises(ValueError):
                decode(self.raw[:i])
        raw = self.raw[:22] + b"\x00\x20" + self.raw[24:]
        with self.assertRaises(ValueError):
            decode(raw)

    def test_xor_ipv4_roundtrip(self):
        for attr in ("XOR-MAPPED-ADDRESS", "XOR-RELAYED-ADDRESS", "XOR-PEER-ADDRESS"):
            raw = bytes(message(stun.Method.ALLOCATE, attrs={attr: ("172.30.0.2", 49160)}))
            self.assertEqual(decode(raw).attributes[attr], ("172.30.0.2", 49160))

    def test_xor_known_value(self):
        value = stun.pack_xor_address(("192.0.2.1", 32853), bytes(12))
        self.assertEqual(value.hex(), "0001a147e112a643")

    def test_integrity_required_valid_wrong_and_missing(self):
        key = key_for("test", "relaylab.local", "longpassword12345")
        signed = bytes(message(stun.Method.REFRESH, attrs={"LIFETIME": 120}, key=key))
        self.assertEqual(decode(signed, key).attributes["LIFETIME"], 120)
        with self.assertRaises(ValueError):
            decode(signed, b"wrong")
        with self.assertRaises(ValueError):
            decode(self.raw, key)
        bad = bytearray(signed)
        bad[-1] ^= 1
        with self.assertRaises(ValueError):
            decode(bytes(bad), key)

    def test_unknown_required_rejected_optional_skipped(self):
        for attr, rejected in ((0x7777, True), (0xF777, False)):
            extra = struct.pack("!HH", attr, 0)
            raw = stun.set_body_length(self.raw, len(self.raw) - 16) + extra
            if rejected:
                with self.assertRaises(ValueError):
                    decode(raw)
            else:
                self.assertEqual(decode(raw).attributes["USERNAME"], "abc")

    def test_data_indication(self):
        raw = bytes(message(stun.Method.DATA, stun.Class.INDICATION,
                            {"XOR-PEER-ADDRESS": ("172.30.0.2", 49161), "DATA": b"\x00abc"}))
        self.assertEqual(decode(raw).attributes["DATA"], b"\x00abc")

    def test_duplicate_attribute_rejected(self):
        raw = stun.set_body_length(self.raw, 16) + self.raw[20:]
        with self.assertRaises(ValueError):
            decode(raw)

    def test_ipv6_outside_mvp(self):
        raw = bytes(message(stun.Method.ALLOCATE, attrs={"XOR-RELAYED-ADDRESS": ("::1", 49160)}))
        with self.assertRaises(ValueError):
            decode(raw)

    def test_error_reserved_bits_masked(self):
        raw = bytearray(bytes(message(stun.Method.ALLOCATE, stun.Class.ERROR, {"ERROR-CODE": (401, "Unauthorized")})))
        raw[26] |= 0xF8
        self.assertEqual(decode(bytes(raw)).attributes["ERROR-CODE"][0], 401)
