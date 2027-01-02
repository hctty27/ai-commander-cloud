"""Review-only SQLite tests; do not initialize a Cloud service or change a real database."""
import pathlib
import sqlite3
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]

class ScopePreview(unittest.TestCase):
    def setUp(self):
        self.db = sqlite3.connect(":memory:")
        self.db.execute("PRAGMA foreign_keys=ON")
        self.db.execute("CREATE TABLE local_accounts(id TEXT PRIMARY KEY)")
        self.db.execute("CREATE TABLE tenant_oidc_identities(issuer TEXT,subject TEXT,PRIMARY KEY(issuer,subject))")
        self.db.executescript((ROOT / "src/storage/sql/shared_spaces.sql").read_text())
        self.db.executescript((ROOT / "docs/shared-space-scope-review.sql").read_text())
        self.db.executemany("INSERT INTO local_accounts VALUES(?)", [(x,) for x in ("owner","member","other","foreign")])
        self.db.executemany("INSERT INTO shared_spaces VALUES(?,?,?,?,?)", [
            ("space","owner","Room",1,"s-epoch"),
            ("space2","owner","Legacy",1,"s-epoch2"),
            ("foreign-space","foreign","Foreign",1,"f-epoch"),
        ])
        self.db.execute("INSERT INTO scope_preview_owned_slot VALUES('owner','space')")
        self.db.execute("INSERT INTO scope_preview_owned_slot VALUES('foreign','foreign-space')")
        self.db.execute("INSERT INTO scope_preview_revision VALUES('space',1,0)")
        self.db.executemany("INSERT INTO shared_space_members VALUES(?,?,?,?)", [
            ("space","member",1,"member-v1"), ("space","other",1,"other-v1"),
            ("foreign-space","member",1,"foreign-member-v1")
        ])
        for device in ("d1","d2","pending"):
            self.db.execute("INSERT INTO shared_space_device_requests VALUES(?,?,?,?,?,NULL)",
                            ("space",device,"owner","share-"+device,1))
            self.db.execute("INSERT INTO scope_preview_pool_edge VALUES('space',?,1)", (device,))
            self.db.execute("INSERT INTO scope_preview_member_edge VALUES('space','member','member-v1',?,1)", (device,))
            if device != "pending":
                self.db.execute("INSERT INTO shared_space_device_consents VALUES(?,?,?,?)",
                                ("share-"+device,"receipt-"+device,"{}",1))
                self.instance("inst-"+device, device)
        self.db.execute("INSERT INTO scope_preview_member_edge VALUES('space','other','other-v1','d1',1)")
        self.instance("other-inst","d1",member="other",membership="other-v1")
        self.db.commit()

    def tearDown(self):
        self.db.close()

    def instance(self, epoch, device, *, member="member", membership="member-v1", receipt=None, space="space", owner="owner"):
        self.db.execute("INSERT INTO scope_preview_instance VALUES(?,?,?,?,?,?,?,?,?,NULL)",
                        (epoch,space,owner,member,membership,device,"share-"+device,
                         receipt or "receipt-"+device,1))

    def rows(self, member="member"):
        return self.db.execute(
            "SELECT device_id,instance_epoch FROM scope_preview_read_projection WHERE member_account_id=? ORDER BY device_id",
            (member,)
        ).fetchall()

    def test_two_layer_intersection_and_no_pending_consent(self):
        self.assertEqual(self.rows(), [("d1","inst-d1"),("d2","inst-d2")])
        self.assertEqual(self.rows("other"), [("d1","other-inst")])
        self.assertEqual(self.rows("foreign"), [])
        self.instance("pending-inst","pending")
        self.assertEqual(self.rows(), [("d1","inst-d1"),("d2","inst-d2")])
        self.db.execute("DELETE FROM scope_preview_pool_edge WHERE device_id='d2'")
        self.assertEqual(self.rows(), [("d1","inst-d1")])

    def test_exact_revocation_and_fresh_epoch_never_restore_old_handle(self):
        # Intended transaction: mark exact old instance revoked AND remove
        # intent. The draft does not implement actual Cloud mutation/outbox.
        with self.db:
            self.db.execute("UPDATE scope_preview_instance SET revoked=2 WHERE instance_epoch='inst-d1'")
            self.db.execute("DELETE FROM scope_preview_member_edge WHERE member_account_id='member' AND device_id='d1'")
        self.assertEqual(self.rows(), [("d2","inst-d2")])
        self.assertEqual(self.rows("other"), [("d1","other-inst")])
        with self.db:
            self.db.execute("INSERT INTO scope_preview_member_edge VALUES('space','member','member-v1','d1',1)")
            self.instance("new-inst-d1","d1")
        self.assertEqual(self.rows(), [("d1","new-inst-d1"),("d2","inst-d2")])
        with self.assertRaises(sqlite3.IntegrityError):
            self.instance("inst-d1","d1")
        self.assertFalse(self.db.execute("SELECT 1 FROM scope_preview_read_projection WHERE instance_epoch='inst-d1'").fetchone())

    def test_native_receipt_member_epoch_and_request_withdrawal_exact(self):
        self.db.execute("UPDATE shared_space_device_consents SET receipt_id='replacement' WHERE share_epoch='share-d1'")
        self.assertEqual(self.rows(), [("d2","inst-d2")])
        self.db.execute("UPDATE shared_space_device_requests SET revoked=2 WHERE device_id='d2'")
        self.assertEqual(self.rows(), [])
        self.db.execute("UPDATE shared_space_device_consents SET receipt_id='receipt-d1' WHERE share_epoch='share-d1'")
        self.db.execute("UPDATE shared_space_members SET epoch='member-v2' WHERE space_id='space' AND account_id='member'")
        self.assertEqual(self.rows(), [])
        self.assertEqual(self.rows("other"), [("d1","other-inst")])

    def test_freeze_revision_and_space_deletion_fail_closed(self):
        self.db.execute("UPDATE scope_preview_revision SET frozen=1 WHERE space_id='space'")
        self.assertEqual(self.rows(), [])
        self.assertEqual(self.rows("other"), [])
        self.db.execute("UPDATE scope_preview_revision SET revision=2,frozen=0 WHERE space_id='space'")
        self.assertEqual(self.rows(), [])
        self.db.execute("UPDATE scope_preview_pool_edge SET revision=2 WHERE space_id='space'")
        self.db.execute("UPDATE scope_preview_member_edge SET revision=2 WHERE space_id='space'")
        self.assertEqual(self.rows(), [("d1","inst-d1"),("d2","inst-d2")])
        self.db.execute("INSERT INTO shared_space_deletions VALUES('space','owner',3)")
        self.assertEqual(self.rows(), [])
        self.assertEqual(self.rows("other"), [])

    def test_one_owned_slot_and_forbid_cross_tenant_owner(self):
        with self.assertRaises(sqlite3.IntegrityError):
            self.db.execute("INSERT INTO scope_preview_owned_slot VALUES('owner','space2')")
        with self.assertRaises(sqlite3.IntegrityError):
            self.db.execute("INSERT INTO scope_preview_owned_slot VALUES('other','space2')")
        with self.assertRaisesRegex(sqlite3.IntegrityError, "FOREIGN KEY"):
            self.instance("bad","distinct-device",owner="foreign")
        with self.assertRaises(sqlite3.IntegrityError):
            self.instance("bad2","d1",member="owner")

if __name__=="__main__":
    unittest.main(verbosity=2)
