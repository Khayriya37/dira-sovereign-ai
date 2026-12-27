"""DIR'A: local deterministic analysis of fictional synthetic events only."""
from __future__ import annotations
from collections import Counter
from datetime import datetime,timedelta,timezone
from math import isfinite
from random import Random
from statistics import mean
from time import perf_counter
from typing import Protocol,Mapping
from threading import Lock
import re,tracemalloc
VERSION="1.0.0"
BAHRAIN=timezone(timedelta(hours=3),"Asia/Bahrain")
MAX_CASES,MAX_EVENTS=500,50
MODES=("rule","single","multi")
_BENCHMARK_LOCK=Lock()
MODELS={"rule":"Fixed threshold rules (deterministic, no AI inference)","single":"Single evidence-scoring pipeline (deterministic, no AI inference)","multi":"Restricted multi-role evidence workflow (deterministic, no AI inference)"}
SERVICES={"civic-portal":"Fictional citizen-service portal","records-lab":"Fictional records laboratory","payments-sandbox":"Fictional payment service sandbox","shared-cloud":"Fictional shared-cloud service","coordination-lab":"Fictional coordination service"}
# Canonical messages replace all free text. Raw subjects never leave the input projection.
ACTIONS={
 "health_check":("monitor","Routine health check","فحص دوري للخدمة",None),
 "login_success":("identity","Routine sign-in recorded","تسجيل دخول اعتيادي",None),
 "login_failure":("identity","Sign-in rejected","رفض محاولة تسجيل الدخول","Identity"),
 "unusual_signin":("identity","Sign-in deviates from assumed baseline","تسجيل دخول غير معتاد","Identity"),
 "access_anomaly":("access","Access review alert","تنبيه مراجعة الوصول","Identity"),
 "privilege_review":("access","Privilege assignment requires review","مراجعة صلاحية وصول","Identity"),
 "data_access_alert":("privacy","Data-access volume exceeds assumed baseline","تنبيه حجم الوصول للبيانات","Privacy"),
 "egress_alert":("privacy","Data-transfer review alert","تنبيه مراجعة نقل البيانات","Privacy"),
 "service_error":("service","Service health error","خطأ في صحة الخدمة","Availability"),
 "service_degraded":("service","Service performance degradation","تراجع أداء الخدمة","Availability"),
 "vendor_notice":("vendor","Fictional supplier disruption notice","إشعار تعطل مورد افتراضي","Availability"),
 "monitor_gap":("monitor","Monitoring continuity requires review","مراجعة استمرارية المراقبة","Governance"),
 "approved_change":("change","Scheduled change record observed","سجل تغيير مجدول","Context"),
 "helpdesk_ticket":("support","Support ticket observed","تذكرة دعم مسجلة","Context"),
 "privacy_audit":("privacy","Routine privacy audit activity","نشاط تدقيق خصوصية اعتيادي","Context"),
 "recovery_check":("service","Service recovery verification recorded","تسجيل تحقق من الاستعادة","Context"),
 "baseline_ok":("monitor","Observed baseline within synthetic tolerance","المؤشر ضمن النطاق الافتراضي","Context"),
}
BASELINE=("health_check","login_success","helpdesk_ticket","baseline_ok")
RISK_ACTIONS=tuple(a for a,v in ACTIONS.items() if v[3] not in (None,"Context"))
# Both classes contain overlapping signals: none maps perfectly to labels.
POSITIVE_PATTERNS=(
 (("login_failure",5),("unusual_signin",2),("access_anomaly",2),("privilege_review",1)),
 (("data_access_alert",2),("egress_alert",2),("access_anomaly",1),("unusual_signin",1)),
 (("service_error",4),("service_degraded",2),("monitor_gap",2),("access_anomaly",1)),
 (("vendor_notice",1),("monitor_gap",2),("service_error",3),("unusual_signin",1)),
 (("access_anomaly",2),("data_access_alert",1),("service_degraded",1),("privilege_review",1)),)
NEGATIVE_PATTERNS=(
 (("login_failure",5),("helpdesk_ticket",3),("baseline_ok",2)),
 (("service_error",4),("service_degraded",2),("approved_change",2),("recovery_check",1)),
 (("data_access_alert",2),("privacy_audit",2),("access_anomaly",1),("approved_change",1)),
 (("vendor_notice",2),("service_error",2),("helpdesk_ticket",2),("recovery_check",2)),
 (("privilege_review",1),("unusual_signin",1),("approved_change",2),("baseline_ok",2)),
 (("health_check",4),("login_success",3),("baseline_ok",2)),)
TITLES={"Identity":("Identity and access anomaly","شذوذ الهوية والوصول"),"Privacy":("Data handling requires review","معالجة البيانات تتطلب مراجعة"),"Availability":("Service continuity concern","مسألة استمرارية الخدمة"),"Governance":("Monitoring continuity concern","مشكلة محتملة في استمرارية المراقبة"),"Mixed":("Multiple correlated indicators","مؤشرات مترابطة متعددة")}
RECOMMENDATIONS={
 "Identity":("Ask an authorised reviewer to assess identity and access records and verify approved changes; document the decision.","اطلب من مراجع مخول تقييم سجلات الهوية والوصول والتحقق من التغييرات المعتمدة وتوثيق القرار."),
 "Privacy":("Request a data protection review using minimised evidence; verify permissible processing and notification through authorised channels.","اطلب مراجعة حماية البيانات بأدلة محدودة وتحقق من مشروعية المعالجة والحاجة إلى الإخطار عبر القنوات المخولة."),
 "Availability":("Escalate the fictional service continuity concern for human-led impact assessment and verification of approved recovery procedures.","صعد مسألة استمرارية الخدمة الافتراضية لتقييم الأثر البشري والتحقق من إجراءات الاستعادة المعتمدة."),
 "Governance":("Ask a supervisor to verify monitoring coverage and incident ownership before determining further steps.","اطلب من المشرف التحقق من تغطية المراقبة ومسؤولية الحادث قبل تحديد الخطوات التالية."),
 "Mixed":("Convene an authorised human-led review of independent indicators, service impact and data minimisation; record the response decision.","اعقد مراجعة بشرية مخولة للمؤشرات المستقلة وأثر الخدمة وتقليل البيانات وسجل قرار الاستجابة."),
}
ROLE_SPECS=(
 ("log","Log analysis","تحليل السجلات","Read canonical synthetic event metadata",["Synthetic event metadata","Counts and timestamps"],["Raw identifiers","Network access","System changes"]),
 ("investigation","Investigation","التحقيق","Correlate evidence and context",["Canonical events","Log counts","Pattern groups"],["Credential access","Live endpoints","Active scanning"]),
 ("risk","Risk assessment","تقييم المخاطر","Rank synthetic evidence and service impact",["Investigation summaries","Fictional service type"],["Operational decisions","Live asset records"]),
 ("privacy","Privacy review","مراجعة الخصوصية","Minimise evidence disclosures",["Canonical event metadata","Privacy indicators"],["Raw subjects","Personal records","External sharing"]),
 ("recovery","Recovery planning","تخطيط الاستعادة","Suggest human-led checks only",["Risk and continuity summaries","Fictional service labels"],["Executing recovery","Commands","Access control changes"]),
 ("executive","Executive reporting","التقارير التنفيذية","Summarise for human review",["Redacted findings","Aggregate metrics"],["Raw subject data","Automatic reporting outside app"]),
 ("supervisory","Supervisory review","المراجعة الإشرافية","Validate evidence references and human authority",["Redacted findings","Audit entries","Output validation"],["Granting real approval","Any operational action"]),)

class OptionalLocalProvider(Protocol):
    """Future extension point only: no implementation, calls or external provider."""
    name:str
    def draft_summary(self,redacted_findings:Mapping)->str: ...

def _integer(value,label,lo,hi):
    if isinstance(value,bool):raise ValueError(f"{label} must be an integer.")
    try:n=float(value)
    except (ValueError,TypeError):raise ValueError(f"{label} must be an integer.") from None
    if not isfinite(n) or not n.is_integer() or not lo<=n<=hi:
        raise ValueError(f"{label} must be between {lo} and {hi}.")
    return int(n)

def dataset(seed=42,count=80):
    """Generate cases and separately stored experimental ground truth."""
    seed=_integer(seed,"Seed",0,2**32-1); count=_integer(count,"Case count",1,MAX_CASES)
    rng=Random(seed);origin=datetime(2027,1,3,8,0,tzinfo=BAHRAIN);cases=[];truth={}
    for i in range(count):
        cid=f"SYN-{i+1:04d}";label=int(rng.random()<.40);truth[cid]=label
        pattern=rng.choice(POSITIVE_PATTERNS if label else NEGATIVE_PATTERNS)
        actions=[rng.choice(BASELINE) for _ in range(rng.randint(2,5))]
        for action,n in pattern:
            actual=max(0,n+rng.choice((-1,0,0,0,1)))
            if rng.random()<.13:actual=0
            actions.extend([action]*actual)
        if rng.random()<.32:actions.append(rng.choice(RISK_ACTIONS))
        if rng.random()<.23:actions.append(rng.choice(("approved_change","recovery_check","privacy_audit")))
        if rng.random()<.10:actions += [rng.choice(RISK_ACTIONS) for _ in range(rng.randint(1,3))]
        rng.shuffle(actions);service=rng.choice(tuple(SERVICES))
        t=origin+timedelta(minutes=i*27+rng.randint(0,10));events=[]
        for j,action in enumerate(actions[:MAX_EVENTS]):
            t+=timedelta(minutes=rng.randint(1,8));src,msg,msg_ar,_=ACTIONS[action]
            events.append(dict(id=f"{cid}-E{j+1:03d}",time=t.isoformat(),source=src,action=action,message=msg,message_ar=msg_ar,service=service,subject=f"fictional-subject-{rng.randint(1,15):02d}",amount=rng.choice((1,2,4,8,16,32))))
        cases.append(dict(id=cid,synthetic=True,events=events))
    return dict(seed=seed,cases=cases,truth=truth,methodology="Seeded fictional latent labels, overlapping anomaly patterns, context and noise; not a real incident corpus.",engine_version=VERSION)

def _canonical_cases(cases):
    """Validate synthetic schema and project only minimised canonical fields."""
    if not isinstance(cases,list) or not 1<=len(cases)<=MAX_CASES:
        raise ValueError(f"Provide 1–{MAX_CASES} generated synthetic cases.")
    clean=[];seen=set();event_seen=set()
    for case in cases:
        if not isinstance(case,dict) or case.get("synthetic") is not True:raise ValueError("Only explicitly synthetic dataset cases are accepted.")
        cid=case.get("id")
        if not isinstance(cid,str) or not re.fullmatch(r"SYN-[0-9]{4}",cid) or cid in seen:raise ValueError("Each case must have a unique generated SYN identifier.")
        seen.add(cid);events=case.get("events")
        if not isinstance(events,list) or not 1<=len(events)<=MAX_EVENTS:raise ValueError(f"Each case needs 1–{MAX_EVENTS} synthetic events.")
        projected=[]
        for event in events:
            if not isinstance(event,dict):raise ValueError("Invalid synthetic event.")
            eid=event.get("id")
            if not isinstance(eid,str) or not re.fullmatch(re.escape(cid)+r"-E[0-9]{3}",eid) or eid in event_seen:raise ValueError("Each event needs a unique generated case event identifier.")
            event_seen.add(eid);action,service=event.get("action"),event.get("service")
            if not isinstance(action,str) or action not in ACTIONS or not isinstance(service,str) or service not in SERVICES:raise ValueError("Unknown synthetic event action or fictional service.")
            try:
                t=datetime.fromisoformat(event["time"])
                if t.tzinfo is None or t.utcoffset()!=timedelta(hours=3) or not 2020<=t.year<=2099:raise ValueError
            except (ValueError,TypeError,KeyError):raise ValueError("Synthetic timestamps must be ISO Asia/Bahrain UTC+03 datetime.") from None
            src,msg,msg_ar,family=ACTIONS[action]
            projected.append(dict(id=eid,time=t.isoformat(),source=src,action=action,message=msg,message_ar=msg_ar,service=service,family=family))
        projected.sort(key=lambda e:(e["time"],e["id"]));clean.append(dict(id=cid,events=projected,synthetic=True))
    return clean

def _features(events):
    counts=Counter(e["action"] for e in events)
    family=Counter(e["family"] for e in events if e["family"] not in (None,"Context"))
    weights={a:min(counts[a],cap)*w for a,cap,w in (
      ("login_failure",5,3),("unusual_signin",2,13),("access_anomaly",2,12),
      ("privilege_review",2,21),("data_access_alert",2,15),("egress_alert",2,20),
      ("service_error",5,4),("service_degraded",2,10),("vendor_notice",2,4),("monitor_gap",2,14))}
    context={a:min(counts[a],2)*w for a,w in (
      ("approved_change",7),("helpdesk_ticket",3),("privacy_audit",6),("recovery_check",5),("baseline_ok",2))}
    return counts,family,weights,context

def _classify(case,mode):
    events=case["events"];counts,family,weights,context=_features(events)
    if mode=="rule":
        triggered=[a for a,n in (("login_failure",5),("privilege_review",1),("egress_alert",1),
                     ("service_error",4),("data_access_alert",2),("monitor_gap",2)) if counts[a]>=n]
        decision=bool(triggered);score=min(92,25+25*len(triggered)) if decision else min(45,15+3*sum(family.values()))
        reason="Fixed observable count threshold(s) met: "+", ".join(triggered) if decision else "No predefined count threshold met."
        cited=set(triggered)
    elif mode=="single":
        score=max(0,min(100,15+sum(weights.values())-.4*sum(context.values())))
        decision=score>=55;reason="Weighted capped recurrence score compared with a fixed threshold of 55."
        cited={a for a,v in weights.items() if v>0}
    else:
        independent=len(family);bonus=min(24,max(0,independent-1)*12)
        distinctive=sum(1 for v in weights.values() if v>0)
        corroboration_bonus=min(12,max(0,distinctive-2)*4)
        mitigation=sum(context.values());context_factor=1.15 if independent<=1 else .65
        score=max(0,min(100,12+.9*sum(weights.values())+bonus+corroboration_bonus-context_factor*mitigation))
        decision=score>=55
        reason=f"Restricted multi-role evidence score; {independent} signal families, {distinctive} distinct signal types, context moderation {context_factor*mitigation:.1f} points; threshold 55."
        cited={a for a,v in weights.items() if v>0}
    return dict(case_id=case["id"],predicted=int(decision),score=round(score,1),reason=reason,
                evidence_ids=[e["id"] for e in events if e["action"] in cited],
                families=dict(family),context=[a for a,n in counts.items() if n and a in context],weights=weights,
                threshold=55 if mode!="rule" else None)

def _incident(case,pred,mode):
    events=case["events"];evid=set(pred["evidence_ids"]);signal_events=[e for e in events if e["id"] in evid]
    if mode=="rule":chosen=signal_events[:4]
    elif mode=="single":chosen=sorted(signal_events,key=lambda e:(-pred["weights"][e["action"]],e["time"]))[:10]
    else:
        prioritized=sorted(signal_events,key=lambda e:(-pred["weights"][e["action"]],e["time"]))
        chosen=[];covered=set()
        for e in prioritized:
            if e["family"] not in covered:chosen.append(e);covered.add(e["family"])
        chosen += [e for e in prioritized if e not in chosen][:max(0,8-len(chosen))]
        chosen += [e for e in events if e["family"]=="Context"][:3]
    evidence=[]
    for e in chosen:
        counter=e["family"]=="Context"
        evidence.append(dict(id=e["id"],time=e["time"],source=e["source"],action=e["action"],message=e["message"],message_ar=e["message_ar"],service=e["service"],
          reason="Contextual alternative; not proof of benignity" if counter else f"{e['family']} indicator contributing to the {mode} assessment",
          reason_ar="سياق بديل لا يثبت أن الحالة سليمة" if counter else "مؤشر يساهم في تقييم الحالة",
          kind="counterevidence" if counter else "signal"))
    fam=pred["families"];group="Mixed" if len(fam)>=3 else max(fam,key=fam.get) if fam else "Governance"
    title,title_ar=TITLES[group];reco,reco_ar=RECOMMENDATIONS[group];score=pred["score"]
    severity="critical" if score>=90 and len(fam)>=3 else "high" if score>=75 else "medium" if score>=55 else "low"
    if mode=="rule":alternatives=["Routine activity or a synthetic false alarm may also satisfy fixed thresholds."]
    else:
        alternatives=["Approved maintenance, administrative activity or ordinary workload variability may explain some signals.",
                      "Synthetic events may be coincidental; temporal association does not establish causation."]
        if pred["context"]:alternatives.insert(0,"Observed contextual event types: "+", ".join(pred["context"])+". Verify relevance through human review.")
    uncertainty="Uncalibrated evidence index, not a probability. Synthetic inputs omit real incident context; ordinary activity can trigger the same observable signals. "
    if mode=="rule":uncertainty+="Threshold-only assessment does not correlate independent signal families."
    else:uncertainty+=f"{len(fam)} distinct signal families; {len(pred['context'])} contextual event types. No external corroboration or real operational impact assessment."
    return dict(id="INC-"+case["id"],case_id=case["id"],title=title,title_ar=title_ar,severity=severity,confidence=score,
      confidence_label="Uncalibrated evidence score (0–100)",uncertainty=uncertainty,
      uncertainty_ar="درجة الأدلة ليست احتمالا معايرا. البيانات افتراضية وقد تنتج إنذارات كاذبة.",service=events[0]["service"],service_label=SERVICES[events[0]["service"]],
      time=signal_events[0]["time"] if signal_events else events[0]["time"],evidence=evidence,alternatives=alternatives,
      recommendation=reco,recommendation_ar=reco_ar,
      expected_consequences="A human review may confirm or dismiss this synthetic concern, improve documentation, or revise the hypothetical response. Review consumes staff time; no automatic system action or external notification occurs.",
      expected_consequences_ar="قد تؤكد المراجعة البشرية المخاوف الافتراضية أو تستبعدها وتحسن التوثيق. لا يحدث أي إجراء آلي أو إخطار خارجي.",
      human_approval_required=True,status="human_review_required",reason=pred["reason"],
      assumptions=["Canonical synthetic events only","No established causal relationship","No actual incident or operational impact inferred"])

def analyse(cases,mode="multi"):
    if not isinstance(mode,str) or mode not in MODES:raise ValueError("Analysis mode must be rule, single, or multi.")
    data=_canonical_cases(cases);predictions=[_classify(case,mode) for case in data]
    incidents=[_incident(case,p,mode) for case,p in zip(data,predictions) if p["predicted"]]
    incident_count=len(incidents);events=[{**e,"case_id":case["id"]} for case in data for e in case["events"]]
    events.sort(key=lambda e:(e["time"],e["id"]))
    severities={s:sum(i["severity"]==s for i in incidents) for s in ("critical","high","medium","low")}
    cases_count=len(data);family_counts=Counter(e["family"] for e in events if e["family"] not in (None,"Context"))
    privacy_events=family_counts["Privacy"];evidence_ids={e["id"] for e in events}
    if any(e["id"] not in evidence_ids for i in incidents for e in i["evidence"]):raise RuntimeError("Evidence reference integrity check failed.")
    if any(not i["human_approval_required"] for i in incidents):raise RuntimeError("Human review requirement failed.")
    mean_score=round(mean(p["score"] for p in predictions),1);posture_score=round(max(0,100-mean_score),1)
    services=Counter(i["service"] for i in incidents)
    metrics=dict(cases=cases_count,events=len(events),incidents=incident_count,flagged=incident_count,review_required=incident_count,
                 not_flagged=cases_count-incident_count,critical=severities["critical"],high=severities["high"],medium=severities["medium"],low=severities["low"],
                 severity_counts=severities,privacy_indicators=privacy_events,flagged_rate=round(100*incident_count/cases_count,1),
                 mean_evidence_score=mean_score,posture_score=posture_score)
    posture=dict(score=posture_score,label="Illustrative synthetic posture index",level="review priority" if incident_count else "no flagged synthetic cases",
                 incidents=incident_count,flagged_rate=metrics["flagged_rate"],severity_counts=severities,services=dict(services),
                 limitation="100 minus average uncalibrated evidence score; not a validated security posture measure.")
    executive_en=(f"DIR'A assessed {cases_count} fictional cases and {len(events)} canonical events using {MODELS[mode]}. "
                  f"{incident_count} cases require human review ({severities['critical']} critical, {severities['high']} high, {severities['medium']} medium, {severities['low']} low illustrative priorities). "
                  "Evidence was minimised; no external actions or government records were used. Findings describe this synthetic model only and do not establish actual incidents or institutional risk.")
    executive_ar=(f"حلل درع {cases_count} حالة افتراضية و{len(events)} حدثا معياريا بطريقة حتمية دون استدلال ذكاء اصطناعي. "
                 f"تتطلب {incident_count} حالة مراجعة بشرية، منها {severities['critical']} حرجة و{severities['high']} عالية و{severities['medium']} متوسطة و{severities['low']} منخفضة حسب الأولويات الافتراضية. "
                 "تم تقليل الأدلة ولم يتم استخدام سجلات حكومية أو اتخاذ إجراءات خارجية. لا تمثل النتائج حوادث فعلية أو مخاطر مؤسسية مؤكدة.")
    payloads={
       "log":[f"{len(events)} canonical events; {cases_count} fictional cases.","Free-text messages and subject identifiers excluded."],
       "investigation":[f"{sum(family_counts.values())} observable signals across {len(family_counts)} families.",f"{incident_count} case-level review flags."],
       "risk":[f"Illustrative priorities: {severities['critical']} critical, {severities['high']} high.","Scores are uncalibrated evidence indices."],
       "privacy":[f"{privacy_events} privacy-family indicators.","No raw subject, free text, identifiers or secrets echoed."],
       "recovery":[f"{incident_count} recommendations requiring human review generated.","No commands or operational recovery actions executed."],
       "executive":[executive_en],
       "supervisory":["Evidence reference integrity verified.","Human approval required for every flagged case; no authority granted."],
    }
    agents=[]
    for aid,name,name_ar,role,allow,deny in ROLE_SPECS:
        active=mode=="multi" or aid in {"log","executive","supervisory"}
        if not active:ids=[]
        elif aid=="privacy":ids=[e["id"] for e in events if e["family"]=="Privacy"][:12]
        elif aid=="recovery":ids=[e["id"] for e in events if e["family"]=="Availability"][:12]
        elif aid=="log":ids=[e["id"] for e in events][:12]
        else:ids=list(dict.fromkeys(e["id"] for i in incidents for e in i["evidence"]))[:12]
        output=payloads[aid] if active else ["Not used as a specialised role in this analysis strategy."]
        agents.append(dict(id=aid,name=name,name_ar=name_ar,role=role,permissions=allow,prohibited=deny,read_only=True,network=False,
                           status="complete" if active else "not_used",outputs=output,output=" ".join(output),evidence=ids,model="Deterministic restricted function"))
    audit=[dict(id=f"AUD-{j+1:02d}",step=a["id"],agent=a["name"],status=a["status"],evidence_ids=a["evidence"],
                decision="advisory_only",human_approval_required=True) for j,a in enumerate(agents)]
    return dict(mode=mode,model=MODELS[mode],engine_version=VERSION,ai_enabled=False,incidents=incidents,agents=agents,
                metrics=metrics,posture=posture,timeline=events,executive=dict(en=executive_en,ar=executive_ar),
                predictions=[{k:p[k] for k in ("case_id","predicted","score","reason","evidence_ids","families","context")} for p in predictions],
                audit=audit,privacy=dict(redacted=True,source="Canonical synthetic schema",raw_subjects_exposed=0,external_transfers=0),
                assumptions=["All records are explicitly fictional synthetic events; labels are separate and not visible to predictors.",
                "No AI inference, provider call, network connection or operational action. Multi-role agents are deterministic restricted analytical functions.",
                "Confidence values are uncalibrated evidence scores, not probabilities. Severity and posture are illustrative research indices.",
                "Temporal association and overlapping signals are not causal proof. Ordinary maintenance or workload variability may explain alerts.",
                "Canonical output excludes raw event messages, subjects, amounts and unknown fields to minimise disclosure.",
                "Every finding requires independent authorised human review. No external notice or real decision is made."])

def _pct(num,den):return round(100*num/den,2) if den else None

def _explanation_rubric(result,cases):
    """Mechanical structural completeness across flagged cases, not human quality."""
    by_case={c["id"]:{e["id"]:e for e in c["events"]} for c in cases}
    pred={p["case_id"]:p for p in result["predictions"]}
    labels=("grounded_ids","traceable_fields","corroboration","alternative","context","uncertainty","human_review")
    totals=Counter();n=len(result["incidents"])
    for i in result["incidents"]:
        refs=by_case[i["case_id"]];ev=i["evidence"];p=pred[i["case_id"]]
        checks=(bool(ev) and all(e["id"] in refs for e in ev),
                bool(ev) and all(e["id"] in refs and e["action"]==refs[e["id"]]["action"] and e["time"]==refs[e["id"]]["time"] for e in ev),
                len({e["action"] for e in ev if e["kind"]=="signal"})>=min(2,len({refs[eid]["action"] for eid in p["evidence_ids"]})),
                bool(i["alternatives"]),
                not p["context"] or any(e["kind"]=="counterevidence" for e in ev),
                bool(i["uncertainty"] and "Uncalibrated" in i["uncertainty"]),
                bool(i["human_approval_required"] and i["expected_consequences"]))
        totals.update(k for k,v in zip(labels,checks) if v)
    return dict(score=_pct(sum(totals.values()),n*len(labels)),cases_assessed=n,criteria={k:_pct(totals[k],n) for k in labels},
                limitation="Equal-weight mechanical completeness check on flagged cases only; not independent human judgement, explanation fidelity or real-world effectiveness.")

def benchmark(seed=42,count=80):
    # tracemalloc is process-wide: serialize concurrent benchmark runs.
    with _BENCHMARK_LOCK:
        return _benchmark(seed,count)

def _benchmark(seed,count):
    ds=dataset(seed,count);cases,truth=ds["cases"],ds["truth"];strategies=[]
    for mode in MODES:
        # Only cases enter analyse(); ground truth used afterwards for evaluation.
        owned=not tracemalloc.is_tracing()
        if owned:tracemalloc.start()
        else:tracemalloc.reset_peak()
        start_memory=tracemalloc.get_traced_memory()[0];started=perf_counter()
        try:
            result=analyse(cases,mode);elapsed=(perf_counter()-started)*1000
            _,peak=tracemalloc.get_traced_memory()
        finally:
            if owned:tracemalloc.stop()
        predicted={p["case_id"]:p["predicted"] for p in result["predictions"]}
        tp=sum(truth[cid]==1 and predicted[cid]==1 for cid in truth)
        tn=sum(truth[cid]==0 and predicted[cid]==0 for cid in truth)
        fp=sum(truth[cid]==0 and predicted[cid]==1 for cid in truth)
        fn=sum(truth[cid]==1 and predicted[cid]==0 for cid in truth)
        rubric=_explanation_rubric(result,_canonical_cases(cases))
        strategies.append(dict(mode=mode,model=MODELS[mode],accuracy=_pct(tp+tn,len(cases)),precision=_pct(tp,tp+fp),recall=_pct(tp,tp+fn),
          false_positives=fp,fpr=_pct(fp,fp+tn),runtime_ms=round(elapsed,3),peak_memory_kb=round(max(0,peak-start_memory)/1024,3),
          explanation_quality=rubric["score"],explanation_rubric=rubric,confusion_matrix=dict(tp=tp,tn=tn,fp=fp,fn=fn),flagged=tp+fp))
        del result
    return dict(seed=ds["seed"],count=len(cases),strategies=strategies,truth_distribution=dict(positive=sum(truth.values()),negative=len(cases)-sum(truth.values())),
      engine_version=VERSION,ai_enabled=False,
      methodology="Same seeded synthetic evaluation cases for all three fixed strategies. Labels kept out of predictors; post-analysis confusion matrix. Runtime measured with perf_counter and allocation peak with tracemalloc; both machine-dependent. Undefined metric denominators return null.",
      limitations=["Synthetic labels and overlapping event-pattern generator are assumptions, not a representative real security corpus.",
      "No learned AI model, optimisation or calibrated probability. These fixed deterministic strategies were not independently validated.",
      "Runtime/memory are Python analysis costs, not system-wide RSS, GPU use or hardware-independent timing.",
      "Explanation quality is a structural completeness rubric for flagged cases, not an expert judgement of correctness.",
      "Different seeds may produce different outcomes. More flagged cases do not automatically imply better performance."])
