import struct
import unittest
from unittest.mock import patch
from preflight_runtime_abi import COMMON, CHECKS, check_symbols, preflight, runtime_capability


def runtime(flags):
    data = bytearray(64)
    data[:6] = b'KP1158'
    struct.pack_into('<Q', data, 16, flags)
    return bytes(data)


class PreflightTest(unittest.TestCase):
    def test_header(self):
        self.assertTrue(runtime_capability(runtime(10))['dual_reservation_abi'])
        self.assertFalse(runtime_capability(runtime(2))['dual_reservation_abi'])
        self.assertFalse(runtime_capability(runtime(14))['dual_reservation_abi'])
        with self.assertRaises(ValueError):
            runtime_capability(b'bad')

    def test_symbol_bounds(self):
        _, issues = check_symbols(['0x00000004 T good', '0x00000008 T duplicate',
                                   '0x0000000c T duplicate', '0x00000003 T unaligned',
                                   '0x00000200 T outside', '0x00000008 D data'],
                                  {'good', 'duplicate', 'unaligned', 'outside', 'data'}, 256)
        self.assertEqual(len(issues), 4)

    def test_modern_and_legacy(self):
        for abi, reserve in [('legacy-2-argument', 'memblock_reserve'),
                             ('four-argument-wrapper-required', '__memblock_reserve')]:
            with self.subTest(abi=abi):
                lines = [f'0x{4 * (i + 1):08x} T {n}' for i, n in
                         enumerate((*COMMON, reserve, '_printk'))]
                info = dict.fromkeys(CHECKS, True)
                info['reservation_abi'] = abi
                with patch('preflight_runtime_abi.audit', return_value=info):
                    result = preflight(bytes(256), lines, runtime(10))
                    self.assertTrue(result['signature_and_symbol_checks_pass'])
                    self.assertFalse(result['patching_authorized'])
                    self.assertFalse(result['runtime_execution_qualified'])
                    self.assertFalse(preflight(bytes(256), lines, runtime(14))['signature_and_symbol_checks_pass'])
                    legacy = preflight(bytes(256), lines, runtime(2))
                    self.assertEqual(legacy['signature_and_symbol_checks_pass'], abi == 'legacy-2-argument')
                    self.assertFalse(preflight(bytes(256), lines[:-1])['signature_and_symbol_checks_pass'])
