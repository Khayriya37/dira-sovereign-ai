"""DIR'A offline synthetic analysis, privacy and benchmark tests."""
import unittest
from copy import deepcopy
import json
from datetime import datetime,timedelta
from pathlib import Path
import analysis

class AnalysisTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.data=analysis.dataset(42,80)

    def test_dataset_repeatable_and_label_separation(self):
        d=self.data
        self.assertEqual(d,analysis.dataset(42,80))
        self.assertNotEqual(d,analysis.dataset(43,80))
        self.assertEqual(len(d["cases"]),80)
        self.assertEqual(set(d["truth"]),{c["id"] for c in d["cases"]})
        self.assertEqual(set(d["truth"].values()),{0,1})
        self.assertTrue(all(c["synthetic"] is True for c in d["cases"]))
        for c in d["cases"]:
            self.assertEqual(set(c),{"id","synthetic","events"})
            for e in c["events"]:
                self.assertNotIn("truth",e);self.assertNotIn("label",e)
                self.assertEqual(datetime.fromisoformat(e["time"]).utcoffset(),timedelta(hours=3))

    def test_strategies_repeatable_and_distinct(self):
        outputs={mode:analysis.analyse(self.data["cases"],mode) for mode in analysis.MODES}
        for mode,r in outputs.items():
            self.assertEqual(r,analysis.analyse(self.data["cases"],mode))
            self.assertFalse(r["ai_enabled"])
            self.assertEqual(len(r["predictions"]),80)
            self.assertEqual(r["metrics"]["incidents"],len(r["incidents"]))
            self.assertEqual(r["metrics"]["not_flagged"]+r["metrics"]["flagged"],80)
            json.dumps(r,allow_nan=False)
        preds=[{p["case_id"] for p in r["predictions"] if p["predicted"]} for r in outputs.values()]
        self.assertTrue(all(preds[x]!=preds[y] for x,y in ((0,1),(1,2),(0,2))))

    def test_labels_not_read_by_predictor(self):
        cases=deepcopy(self.data["cases"])
        base=analysis.analyse(cases)
        for c in cases:
            c["truth"]=1-self.data["truth"][c["id"]];c["label"]="misleading"
            for e in c["events"]:e["prediction"]=0;e["ground_truth"]=1
        self.assertEqual(base,analysis.analyse(cases))

    def test_privacy_canonical_projection(self):
        cases=deepcopy(self.data["cases"])
        for e in cases[0]["events"]:
            e["message"]="SECRET password=very-private secret@example.invalid"
            e["subject"]="private identity token"
            e["source"]="private-host-123"
            e["amount"]="SECRET"
            e["credentials"]="independent credential"
        r=analysis.analyse(cases)
        serialized=json.dumps(r)
        for private in ("SECRET","very-private","secret@example.invalid","private identity token","private-host-123","independent credential"):
            self.assertNotIn(private,serialized)
        self.assertEqual(r,analysis.analyse(self.data["cases"]))
        self.assertEqual(r["privacy"]["raw_subjects_exposed"],0)
        self.assertTrue(r["privacy"]["redacted"])

    def test_grounded_incidents_and_agents(self):
        result=analysis.analyse(self.data["cases"],"multi")
        self.assertGreater(len(result["incidents"]),0)
        ids={i["id"] for i in result["incidents"]}
        self.assertEqual(len(ids),len(result["incidents"]))
        byid={e["id"]:e for e in result["timeline"]}
        for i in result["incidents"]:
            self.assertTrue(i["human_approval_required"])
            self.assertEqual(i["status"],"human_review_required")
            self.assertTrue(i["alternatives"] and i["uncertainty"] and i["recommendation_ar"])
            self.assertTrue(0<=i["confidence"]<=100)
            self.assertTrue(i["evidence"])
            for e in i["evidence"]:
                self.assertIn(e["id"],byid)
                self.assertEqual(i["case_id"],byid[e["id"]]["case_id"])
                self.assertEqual(e["action"],byid[e["id"]]["action"])
        self.assertEqual(len(result["agents"]),7)
        for a in result["agents"]:
            self.assertTrue(a["permissions"] and a["prohibited"] and a["read_only"])
            self.assertFalse(a["network"]);self.assertEqual(a["status"],"complete")
            self.assertTrue(all(e in byid for e in a["evidence"]))
        self.assertTrue(all(x["decision"]=="advisory_only" and x["human_approval_required"] for x in result["audit"]))
        self.assertTrue(result["executive"]["en"] and result["executive"]["ar"])

    def test_no_mislabelled_specialised_roles(self):
        for mode in ("rule","single"):
            r=analysis.analyse(self.data["cases"],mode)
            unused={a["id"] for a in r["agents"] if a["status"]=="not_used"}
            self.assertEqual(unused,{"investigation","risk","privacy","recovery"})

    def test_benchmark_confusion_and_measured_resources(self):
        b=analysis.benchmark(42,80)
        self.assertEqual(b["count"],80)
        self.assertEqual(len(b["strategies"]),3)
        for st in b["strategies"]:
            conf=st["confusion_matrix"];self.assertEqual(sum(conf.values()),80)
            self.assertEqual(st["false_positives"],conf["fp"])
            self.assertEqual(st["accuracy"],round(100*(conf["tp"]+conf["tn"])/80,2))
            pred={p["case_id"]:p["predicted"] for p in analysis.analyse(self.data["cases"],st["mode"])["predictions"]}
            self.assertEqual(conf["tp"],sum(pred[k]==1 and v==1 for k,v in self.data["truth"].items()))
            self.assertEqual(conf["fp"],sum(pred[k]==1 and v==0 for k,v in self.data["truth"].items()))
            self.assertGreater(st["runtime_ms"],0);self.assertGreater(st["peak_memory_kb"],0)
            self.assertEqual(st["explanation_quality"],st["explanation_rubric"]["score"])
        again=analysis.benchmark(42,80)
        for x,y in zip(b["strategies"],again["strategies"]):
            for k in ("accuracy","precision","recall","false_positives","fpr","confusion_matrix","explanation_quality"):
                self.assertEqual(x[k],y[k])
        json.dumps(b,allow_nan=False)

    def test_single_case_undefined_denominators(self):
        b=analysis.benchmark(1,1)
        for st in b["strategies"]:
            c=st["confusion_matrix"]
            if not c["tp"]+c["fp"]:self.assertIsNone(st["precision"])
            if not c["tp"]+c["fn"]:self.assertIsNone(st["recall"])
            if not c["fp"]+c["tn"]:self.assertIsNone(st["fpr"])
        json.dumps(b,allow_nan=False)

    def test_bad_inputs(self):
        for seed,count in ((-1,20),(True,20),(42,0),(42,501),(42,3.4)):
            with self.subTest(seed=seed,count=count),self.assertRaises(ValueError):analysis.dataset(seed,count)
        with self.assertRaises(ValueError):analysis.analyse([])
        with self.assertRaises(ValueError):analysis.analyse(self.data["cases"],"online")
        for field,value in (("synthetic",False),("id","REAL-ID"),("events",[])):
            c=deepcopy(self.data["cases"][:1]);c[0][field]=value
            with self.assertRaises(ValueError):analysis.analyse(c)
        for field,value in (("action","unrecognised"),("service","real-customer"),("id","unknown"),("time","2027-01-03T02:00Z")):
            c=deepcopy(self.data["cases"][:1]);c[0]["events"][0][field]=value
            with self.assertRaises(ValueError):analysis.analyse(c)

    def test_bounded_dataset_and_sample(self):
        d=analysis.dataset(7,500);self.assertEqual(len(d["cases"]),500)
        self.assertTrue(all(1<=len(c["events"])<=analysis.MAX_EVENTS for c in d["cases"]))
        sample=Path(__file__).resolve().parents[1]/"examples"/"synthetic_dataset.json"
        self.assertEqual(json.loads(sample.read_text(encoding="utf-8")),analysis.dataset(42,20))

if __name__=="__main__":unittest.main()
