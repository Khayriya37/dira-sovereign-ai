"""DIR'A security regression tests: in-memory, synthetic only."""
import hashlib,json,sqlite3,unittest
from unittest.mock import patch
import security
PW="Synthetic-Test-Passphrase-01"
PW2="Synthetic-Test-Passphrase-02"

class SecurityTests(unittest.TestCase):
    def setUp(self):
        self.db=sqlite3.connect(":memory:")
        self.store=security.SecurityStore(self.db)
    def tearDown(self): self.db.close()
    def admin(self): return self.store.setup("fictional.admin",PW)

    def test_setup_once_validation_hash_salt_no_raw(self):
        self.assertFalse(self.store.has_users())
        for user,password in (("a",PW),("admin","tiny")):
            with self.assertRaises(ValueError): self.store.setup(user,password)
        admin=self.admin()
        self.assertTrue(self.store.has_users())
        self.assertEqual(admin["role"],"admin")
        self.assertEqual(set(admin),{"id","username","role"})
        with self.assertRaises(ValueError): self.store.setup("otheradmin",PW)
        self.store.create_user(admin,"second",PW,"viewer")
        rows=list(self.db.execute("SELECT password_hash,salt,iterations FROM security_users ORDER BY id"))
        self.assertNotEqual(rows[0]["salt"],rows[1]["salt"])
        self.assertNotEqual(rows[0]["password_hash"],rows[1]["password_hash"])
        self.assertGreaterEqual(rows[0]["iterations"],600_000)
        self.assertNotIn(PW,"\n".join(self.db.iterdump()))
        self.assertTrue(self.store.verify_audit())

    def test_auth_session_logout_expiry_hash(self):
        admin=self.admin()
        self.assertIsNone(self.store.authenticate(admin["username"],PW2))
        token,user=self.store.authenticate("FICTIONAL.ADMIN",PW)
        self.assertEqual(user,admin)
        self.assertEqual(self.store.session(token),admin)
        h=self.db.execute("SELECT token_hash FROM security_sessions").fetchone()[0]
        self.assertEqual(h,hashlib.sha256(token.encode()).hexdigest())
        self.assertNotIn(token,"\n".join(self.db.iterdump()))
        self.store.logout(token)
        self.assertIsNone(self.store.session(token))
        token,_=self.store.authenticate("fictional.admin",PW)
        self.db.execute("UPDATE security_sessions SET expires=0")
        self.db.commit()
        self.assertIsNone(self.store.session(token))
        self.assertEqual(self.db.execute("SELECT count(*) FROM security_sessions").fetchone()[0],0)
        self.assertTrue(self.store.verify_audit())

    def test_roles_and_stale_identity(self):
        admin=self.admin()
        analyst=self.store.create_user(admin,"analysis",PW2,"analyst")
        reviewer=self.store.create_user(admin,"review",PW2,"reviewer")
        viewer=self.store.create_user(admin,"observer",PW2,"viewer")
        self.assertTrue(self.store.authorize(admin,"manage"))
        for p in ("analyse","benchmark","resilience"): self.assertTrue(self.store.authorize(analyst,p))
        for p in ("review","audit"): self.assertFalse(self.store.authorize(analyst,p))
        self.assertTrue(self.store.authorize(reviewer,"review"))
        self.assertFalse(self.store.authorize(reviewer,"analyse"))
        self.assertTrue(self.store.authorize(viewer,"view"))
        self.assertFalse(self.store.authorize(viewer,"review"))
        self.assertFalse(self.store.authorize(dict(viewer,role="admin"),"manage"))
        self.assertFalse(self.store.authorize(None,"view"))
        self.assertFalse(self.store.authorize(admin,"unknown"))
        with self.assertRaises(PermissionError): self.store.create_user(analyst,"bad",PW2,"admin")
        with self.assertRaises(ValueError): self.store.create_user(admin,"observer",PW,"viewer")
        with self.assertRaises(ValueError): self.store.create_user(admin,"other",PW,"superuser")
        with self.assertRaises(PermissionError): self.store.set_retention(viewer,40)
        self.assertEqual(self.store.set_retention(admin,40),40)
        self.assertEqual(self.store.get_retention(),40)

    def test_per_account_rate_limit_and_window(self):
        admin=self.admin()
        with patch.object(security.time,"time",return_value=10_000):
            for _ in range(security.RATE_USER_MAX): self.assertIsNone(self.store.authenticate(admin["username"],PW2))
            self.assertIsNone(self.store.authenticate(admin["username"],PW))
            self.assertLessEqual(self.db.execute("SELECT count(*) FROM security_login_rate").fetchone()[0],security.RATE_BUCKETS_MAX)
        with patch.object(security.time,"time",return_value=10_000+security.RATE_WINDOW+1):
            token,user=self.store.authenticate(admin["username"],PW)
            self.assertEqual(user,admin)
            self.assertGreater(len(token),40)

    def test_global_limit_even_unknown_names(self):
        with patch.object(security,"RATE_GLOBAL_MAX",3),patch.object(security.time,"time",return_value=1000):
            admin=self.admin()
            for i in range(3): self.assertIsNone(self.store.authenticate("unregistered"+str(i),PW))
            self.assertIsNone(self.store.authenticate(admin["username"],PW))
            self.assertIsNone(self.store.authenticate("unregistered4",PW))
            self.assertEqual(self.db.execute("SELECT count(*) FROM security_login_rate").fetchone()[0],4)

    def test_audit_redacts_and_detects_edits(self):
        admin=self.admin()
        self.store.audit(admin,"analysis_complete",{"prompt":"synthetic PRIVATE raw text","password":PW,"label":"person@example.test","rows":2})
        self.assertTrue(self.store.verify_audit())
        rows=self.store.audit_rows(1)
        self.assertEqual(len(rows),1)
        self.assertEqual(rows[0]["action"],"analysis_complete")
        detail=json.loads(rows[0]["detail"])
        self.assertEqual(detail["label"],"[EMAIL]")
        self.assertEqual(detail["prompt"],"[REDACTED]")
        self.assertEqual(detail["password"],"[REDACTED]")
        self.assertNotIn(PW,rows[0]["detail"])
        self.db.execute("UPDATE security_audit SET detail='tampered' WHERE id=1")
        self.db.commit()
        self.assertFalse(self.store.verify_audit())

    def test_audit_detects_tail_truncation(self):
        self.admin()
        self.db.execute("DELETE FROM security_audit")
        self.db.commit()
        self.assertFalse(self.store.verify_audit())
        with self.assertRaises(RuntimeError): self.store.audit(None,"new_event",{})

    def test_redaction(self):
        original="person@example.test +973 3600 1234 192.0.2.1 2001:db8::1 123456789 api_key=fictionalvalue Bearer aBcD1234EfGh5678"
        out=security.redact(original)
        for secret in ("person@example.test","3600 1234","192.0.2.1","2001:db8::1","123456789","fictionalvalue","aBcD1234EfGh5678"):
            self.assertNotIn(secret,out["text"])
        self.assertGreaterEqual(sum(out["counts"].values()),7)
        self.assertEqual(security.redact("2026-12-28 999.9.2.1 plain text")["text"],"2026-12-28 999.9.2.1 plain text")
        self.assertEqual(security.redact(out["text"])["text"],out["text"])

if __name__=="__main__": unittest.main()
