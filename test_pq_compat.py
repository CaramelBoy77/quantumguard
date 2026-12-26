import base64
import unittest
from pq_compat import canonical, digest, fixtures, message, receipt, shape


class CompatibilityTests(unittest.TestCase):
    def observed(self):
        return {k: shape(base64.b64decode(v['wire_base64'])) for k, v in fixtures().items()}

    def test_explicit_expected_offsets(self):
        v = fixtures()['v2-ml-dsa-44']; raw = base64.b64decode(v['wire_base64'])
        self.assertEqual(len(raw), 3844)
        self.assertEqual(raw[0], 0x82)
        self.assertEqual(raw[110], 1)
        self.assertEqual(v['wire_sha256'], digest(raw))
        self.assertEqual(shape(raw)['message_bytes'], 110)

    def test_all_vectors(self):
        self.assertTrue(receipt(self.observed())['passed'])

    def test_deterministic_hash(self):
        a = receipt(self.observed()); b = receipt(dict(reversed(list(self.observed().items()))))
        self.assertEqual(a, b)
        checksum = a.pop('receipt_sha256')
        self.assertEqual(digest(canonical(a)), checksum)

    def test_missing_and_modified_results_fail(self):
        observed = self.observed(); del observed['v2-mixed']
        self.assertFalse(receipt(observed)['passed'])
        observed = self.observed(); observed['v2-ml-dsa-44']['signers'][0]['signature_bytes'] = 64
        self.assertFalse(receipt(observed)['passed'])

    def test_extra_ids_fail(self):
        observed = self.observed(); observed['undocumented'] = {'error':'whatever'}
        self.assertFalse(receipt(observed)['passed'])

    def test_reject_not_covered_config(self):
        raw = bytearray(message(2)); raw[4] = 1
        self.assertEqual(shape(raw), {'error':'CONFIG_NOT_COVERED'})

    def test_malformed_header(self):
        self.assertEqual(shape(b'\x82'), {'error':'TRUNCATED_HEADER'})
        raw = bytearray(message(2)); raw[1] = 0
        self.assertEqual(shape(raw), {'error':'INVALID_HEADER'})

if __name__ == '__main__': unittest.main()
