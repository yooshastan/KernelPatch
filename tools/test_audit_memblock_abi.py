import unittest
from audit_memblock_abi import audit, classify

def sig(ret, *args):
    return {'return': ret, 'args': list(args)}

class MemblockAuditTest(unittest.TestCase):
    def test_legacy(self):
        self.assertEqual(classify({'memblock_reserve': sig('int', 'phys_addr_t', 'phys_addr_t')})
                         ['reservation_abi'], 'legacy-2-argument')

    def test_modern(self):
        result = classify({'__memblock_reserve': sig('int', 'phys_addr_t', 'phys_addr_t', 'int', 'memblock_flags')})
        self.assertEqual(result['reservation_abi'], 'four-argument-wrapper-required')
        self.assertFalse(result['runtime_qualified'])

    def test_unknown_is_not_qualified(self):
        result = classify({'__memblock_reserve': sig('int', 'phys_addr_t', 'phys_addr_t')})
        self.assertEqual(result['reservation_abi'], 'unverified')
        self.assertFalse(result['runtime_qualified'])

    def test_virtual_allocator_not_physical_allocator(self):
        result = classify({'memblock_alloc_try_nid': sig('pointer', *(['phys_addr_t'] * 4), 'int')})
        self.assertTrue(result['virtual_allocator_fallback_signature_matches'])
        self.assertFalse(result['physical_allocator_signature_matches'])

    def test_reject_nonimage_and_missing_btf(self):
        with self.assertRaises(ValueError):
            audit(b'not an image')
        image = bytearray(64)
        image[56:60] = b'ARM\x64'
        with self.assertRaises(ValueError):
            audit(bytes(image))

if __name__ == '__main__':
    unittest.main()
