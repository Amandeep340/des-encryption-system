"""Unit tests for DES core implementation and security analysis utilities."""

import unittest

import des_core


class TestDesCore(unittest.TestCase):
    def test_nist_single_block_vector_1(self) -> None:
        # Standard NIST DES test vector:
        # Key = 133457799BBCDFF1, Plaintext = 0123456789ABCDEF -> Ciphertext = 85E813540F0AB405
        key = bytes.fromhex("133457799BBCDFF1")
        pt = bytes.fromhex("0123456789ABCDEF")
        expected_ct = bytes.fromhex("85E813540F0AB405")

        subkeys = des_core.generate_subkeys(key)
        ct, _ = des_core.des_block(pt, subkeys, decrypt=False)
        self.assertEqual(ct, expected_ct)

        dec, _ = des_core.des_block(ct, subkeys, decrypt=True)
        self.assertEqual(dec, pt)

    def test_nist_single_block_vector_2(self) -> None:
        # Key = 0E329232EA6D0D73, Plaintext = 8787878787878787 -> Ciphertext = 0000000000000000
        key = bytes.fromhex("0E329232EA6D0D73")
        pt = bytes.fromhex("8787878787878787")
        expected_ct = bytes.fromhex("0000000000000000")

        subkeys = des_core.generate_subkeys(key)
        ct, _ = des_core.des_block(pt, subkeys, decrypt=False)
        self.assertEqual(ct, expected_ct)

    def test_round_trip_cbc_and_ecb(self) -> None:
        key = des_core.normalize_key("MySecret", "text")
        message = "DES test message with Unicode: 🔐✨ and multiple blocks!"

        for mode in ("CBC", "ECB"):
            for fmt in ("hex", "base64"):
                ct = des_core.encrypt_message(message, key, mode=mode, output_format=fmt)
                pt = des_core.decrypt_message(ct, key, mode=mode, input_format=fmt)
                self.assertEqual(pt, message)

    def test_wrong_key_raises_value_error(self) -> None:
        key1 = des_core.normalize_key("Correct1", "text")
        key2 = des_core.normalize_key("WrongKey", "text")
        ct = des_core.encrypt_message("Sensitive payload", key1, mode="CBC", output_format="hex")
        with self.assertRaises(ValueError):
            des_core.decrypt_message(ct, key2, mode="CBC", input_format="hex")

    def test_avalanche_effect(self) -> None:
        key = des_core.normalize_key("SecretK1", "text")
        res_pt = des_core.measure_avalanche("TestMsg1", key, target="plaintext", bit_index=0)
        res_key = des_core.measure_avalanche("TestMsg1", key, target="key", bit_index=0)

        self.assertEqual(len(res_pt.round_diffs), 16)
        self.assertGreater(res_pt.bits_changed, 20)
        self.assertGreater(res_key.bits_changed, 20)

    def test_reduced_brute_force(self) -> None:
        res = des_core.run_reduced_brute_force("AttackMe", bit_width=8)
        self.assertTrue(res.found)
        self.assertEqual(res.recovered_plaintext, "AttackMe")
        self.assertLessEqual(res.attempts, 256)
        self.assertGreater(res.keys_per_second, 0.0)

    def test_full_56bit_estimator(self) -> None:
        rows = des_core.estimate_full_56bit_times(10_000.0)
        self.assertEqual(len(rows), 4)
        self.assertIn("EFF", rows[2][0])


if __name__ == "__main__":
    unittest.main()
