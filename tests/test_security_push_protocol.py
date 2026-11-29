import base64
import unittest

from security_push_protocol import (
    build_biophoto_command,
    build_user_command,
    mask_pin,
    mask_sn,
    parse_ack,
    parse_rtlog_or_transaction,
    sanitize_name,
    upload_response,
    validate_jpeg,
    validate_pin,
)


class TestSecurityPushProtocol(unittest.TestCase):
    def test_opaque_numeric_pin_validation(self):
        self.assertEqual(validate_pin("1"), "1")
        self.assertEqual(validate_pin("123"), "123")
        self.assertEqual(validate_pin("00123"), "00123")
        self.assertEqual(validate_pin("700000000001"), "700000000001")
        self.assertEqual(validate_pin(12345), "12345")

        with self.assertRaises(ValueError):
            validate_pin("123a")
        with self.assertRaises(ValueError):
            validate_pin("")
        with self.assertRaises(ValueError):
            validate_pin(None)

    def test_sanitize_name(self):
        raw_name = "Nguyen\tVan\r\nA"
        sanitized = sanitize_name(raw_name)
        self.assertNotIn("\t", sanitized)
        self.assertNotIn("\r", sanitized)
        self.assertNotIn("\n", sanitized)
        self.assertEqual(sanitized, "Nguyen Van  A")

    def test_jpeg_soi_eoi_validation(self):
        valid_jpeg = b"\xff\xd8\x00\x10JFIF\x00\xff\xd9"
        self.assertTrue(validate_jpeg(valid_jpeg))

        with self.assertRaises(ValueError):
            validate_jpeg(b"\x00\xd8\xff\xd9")
        with self.assertRaises(ValueError):
            validate_jpeg(b"not a jpeg")

    def test_build_user_and_biophoto_commands(self):
        valid_jpeg = b"\xff\xd8\xff\xd9"
        user_cmd = build_user_command(10, "12345", "Synthetic User")
        self.assertTrue(user_cmd.startswith("C:10:DATA UPDATE user "))
        self.assertIn("Pin=12345", user_cmd)

        bio_cmd = build_biophoto_command(11, "12345", valid_jpeg)
        self.assertTrue(bio_cmd.startswith("C:11:DATA UPDATE biophoto "))
        self.assertIn("PIN=12345", bio_cmd)
        self.assertIn("Type=9", bio_cmd)

    def test_parse_ack(self):
        parsed = parse_ack("ID=100&Return=0")
        self.assertEqual(parsed, {"cmd_id": 100, "return_code": 0})

        parsed_neg = parse_ack("ID=101&return=-100")
        self.assertEqual(parsed_neg, {"cmd_id": 101, "return_code": -100})

    def test_parse_rtlog_or_transaction_preserves_raw_verifytype(self):
        line = "2026-08-01 12:30:00\t12345\t15\t1\t0\t0"
        parsed = parse_rtlog_or_transaction(line, sn="DEV-SN-01", source_table="transaction")
        self.assertEqual(parsed["pin"], "12345")
        self.assertEqual(parsed["verifytype"], "15")
        self.assertEqual(parsed["event_code"], "1")
        self.assertEqual(parsed["sn"], "DEV-SN-01")

        kv_line = "time=2026-08-01 12:30:00\tpin=54321\tverifytype=1010000000000000\tevent=0\tindex=77\tinoutstatus=1"
        parsed_kv = parse_rtlog_or_transaction(kv_line, sn="DEV-SN-01", source_table="rtlog")
        self.assertEqual(parsed_kv["pin"], "54321")
        self.assertEqual(parsed_kv["verifytype"], "1010000000000000")

    def test_parse_real_attlog_uses_pin_then_timestamp_order(self):
        line = "2\t2026-08-01 15:45:29\t255\t1\t0\t0\t0\t0\t0\t0"
        parsed = parse_rtlog_or_transaction(line, sn="DEV-SN-01", source_table="ATTLOG")
        self.assertEqual(parsed["pin"], "2")
        self.assertEqual(parsed["timestamp"], "2026-08-01 15:45:29")
        self.assertEqual(parsed["verifytype"], "255")

    def test_upload_response_fdata_returns_ok(self):
        self.assertEqual(upload_response("/iclock/fdata", {}), "OK")

    def test_safe_masked_logging(self):
        self.assertEqual(mask_sn("DEV-SN-0013"), "***0013")
        self.assertEqual(mask_pin("034205005951"), "***5951")


if __name__ == "__main__":
    unittest.main()
