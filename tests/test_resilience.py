"""Offline tests: only fictitious generated services and bytes."""
import hashlib,json,sys,unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from resilience import default_services, synthetic_backup, validate_services, simulate_recovery
class ResilienceTests(unittest.TestCase):
    def test_closure_and_topological_recovery(self):
        r=simulate_recovery("storage")
        self.assertEqual(set(r["impacted"]),{"storage","compute","audit","portal"})
        nodes={x["id"]:x for x in r["services"]}
        self.assertEqual(nodes["identity"]["status"],"available")
        self.assertEqual(nodes["gateway"]["outage_minutes"],0)
        for n in nodes.values():
            if n["status"]=="restored":
                for dep in n["depends_on"]:
                    d=nodes[dep]
                    if d["status"]=="restored":
                        self.assertGreater(n["recovery_time"],d["recovery_time"])
        self.assertEqual(r["metrics"]["recovery_minutes"],nodes["portal"]["recovery_time"])
        self.assertEqual(r["metrics"]["recovered_count"],4)
        self.assertEqual([e["time"] for e in r["timeline"]],sorted(e["time"] for e in r["timeline"]))
    def test_backup_integrity_and_blocked_propagation(self):
        clean=simulate_recovery("identity",seed=17)
        bad=simulate_recovery("identity",seed=17,tampered=True)
        self.assertTrue(clean["backup"]["match"])
        self.assertFalse(bad["backup"]["match"])
        self.assertEqual(clean["backup"]["expected_hash"],bad["backup"]["expected_hash"])
        self.assertNotEqual(bad["backup"]["hash"],bad["backup"]["expected_hash"])
        self.assertEqual(bad["backup"]["status"],"tampered")
        self.assertEqual(bad["metrics"]["blocked_count"],4)
        self.assertEqual(bad["metrics"]["recovered_count"],0)
        self.assertIsNone(bad["metrics"]["recovery_minutes"])
        self.assertIsNone(bad["metrics"]["service_outage_minutes"])
        self.assertFalse(any(e["action"]=="Simulated restoration complete" for e in bad["timeline"]))
        self.assertTrue(all(x["requires_approval"] for x in bad["recommendations"]))
    def test_sha256_generated_reference(self):
        data=json.dumps({"label":"DIRA fictional generated backup","service":"storage","seed":42},ensure_ascii=False,sort_keys=True,separators=(",",":")).encode("utf-8")
        self.assertEqual(synthetic_backup("storage",42)["hash"],hashlib.sha256(data).hexdigest())
    def test_seed_reproducibility_and_no_mutation(self):
        services=default_services()
        before=json.dumps(services,sort_keys=True)
        self.assertEqual(simulate_recovery("identity",services,15),simulate_recovery("identity",services,15))
        outcomes={simulate_recovery("identity",services,s)["metrics"]["recovery_minutes"] for s in range(20)}
        self.assertGreater(len(outcomes),1)
        self.assertEqual(before,json.dumps(services,sort_keys=True))
    def test_rto_and_rpo_assessment(self):
        services=default_services()
        services[0].update(rto=1,rpo=0,backup_age=5)
        r=simulate_recovery("identity",services)
        failed=next(s for s in r["services"] if s["id"]=="identity")
        self.assertFalse(failed["rto_met"]);self.assertFalse(failed["rpo_met"])
        self.assertEqual(r["metrics"]["rpo_breached"],1)
        self.assertEqual(r["metrics"]["rpo_not_assessed"],3)
        self.assertTrue(r["metrics"]["rto_breached"]>=1)
        self.assertTrue(all(s["rpo_met"] is None for s in r["services"] if s["id"]!="identity"))
    def test_graph_validation(self):
        variants=[lambda s:s.append(dict(s[0])),lambda s:s[0].update(depends_on=["missing"]),
                  lambda s:s[0].update(depends_on=["identity"]),lambda s:s[0].update(depends_on=["portal"]),
                  lambda s:s[0].update(rto=-1),lambda s:s[0].update(backup_age=True),
                  lambda s:s[0].update(depends_on=["storage","storage"])]
        for mutate in variants:
            with self.subTest(mutate=mutate):
                services=default_services();mutate(services)
                with self.assertRaises(ValueError):validate_services(services)
        with self.assertRaises(ValueError):simulate_recovery("missing")
        with self.assertRaises(ValueError):simulate_recovery("identity",seed=-1)
        with self.assertRaises(ValueError):simulate_recovery("identity",tampered=1)
    def test_disjoint_single_leaf_failure(self):
        r=simulate_recovery("portal")
        self.assertEqual(r["impacted"],["portal"])
        self.assertEqual(r["metrics"]["recovered_count"],1)
        self.assertEqual(r["metrics"]["recovery_minutes"],r["metrics"]["service_outage_minutes"])
if __name__=="__main__":unittest.main()
