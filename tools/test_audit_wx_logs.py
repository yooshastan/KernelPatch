import unittest
from audit_wx_logs import audit

BOOT = "AXION_VLAB_PID1_REACHED\n"
KP = ("KernelPatch Version: e00\n"
      "Axion BTF boot task and credential layout validated; no mutation probes\n"
      "resolve_struct done: 0\n")
OK = "Checked W+X mappings: passed, no W+X pages found\n"
BAD = "Checked W+X mappings: FAILED, 1301 W+X pages found, 0 non-UXN pages found\n"

class TestAudit(unittest.TestCase):
    def test_control(self):
        self.assertTrue(audit(BOOT+OK, False)["qualification_pass"])

    def test_patched(self):
        self.assertTrue(audit(BOOT+KP+OK, True)["qualification_pass"])

    def test_v3(self):
        r = audit(BOOT+KP+BAD+BAD, True)
        self.assertTrue(r["startup_pass"])
        self.assertFalse(r["qualification_pass"])
        self.assertEqual(r["audit_counts"], [(1301,0)])

    def test_missing_audit(self):
        self.assertFalse(audit(BOOT+KP, True)["qualification_pass"])

    def test_missing_runtime(self):
        self.assertFalse(audit(BOOT+OK, True)["qualification_pass"])

    def test_conflicting_audits(self):
        self.assertFalse(audit(BOOT+KP+OK+BAD, True)["qualification_pass"])

    def test_panic_after_pid1(self):
        self.assertFalse(audit(BOOT+KP+OK+"Kernel panic - not syncing",True)["qualification_pass"])

    def test_region_arithmetic(self):
        r = audit(BOOT+KP+BAD+
          "KP Text: ffffffe71ba6f000, ffffffe71baa1b60\n"
          "KP Data: ffffffe71baaf000, ffffffe71baf67d0\n"
          "KP Extra: ffffffe71baff000, ffffffe71baff080\n"
          "KP Hook: ffffffe71bb00000, ffffffe71bc00000\n"
          "KP ROX: ffffffe71be00000, ffffffe71c200000\n",True)
        self.assertEqual(r["candidate_region_pages"],{"padding":21,"hook":256,"executable_pool":1024})

if __name__=="__main__":
    unittest.main()
