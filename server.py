"""DIR'A local research server. Synthetic data only. No network AI."""
from __future__ import annotations
import argparse,datetime as dt,json,os,sqlite3,sys,time,uuid,webbrowser,threading,shutil,platform
from pathlib import Path
from http.server import ThreadingHTTPServer,BaseHTTPRequestHandler
from http.cookies import SimpleCookie
from urllib.parse import urlsplit,parse_qs
from analysis import dataset,analyse,benchmark
from security import SecurityStore,redact
from resilience import default_services,simulate_recovery
ROOT=Path(__file__).resolve().parent
VERSION="0.1.1"
PERMS=("view","analyse","benchmark","resilience","review","manage","audit","retention")
def now():return dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds")
def js(v):return json.dumps(v,ensure_ascii=False,allow_nan=False,separators=(",",":"))
def integer(v,lo,hi):
    if type(v) is not int or not lo<=v<=hi:raise ValueError(f"Enter a whole number between {lo} and {hi}.")
    return v
def text(v,limit=1000):
    if not isinstance(v,str) or not v.strip() or len(v)>limit:raise ValueError("Enter valid text.")
    return v.strip()
class Workspace:
    def __init__(self,path):
        self.path=path;self.started=time.monotonic()
        self.db=sqlite3.connect(path,timeout=15,check_same_thread=False);self.db.row_factory=sqlite3.Row
        self.db.execute("PRAGMA foreign_keys=ON")
        self.auth=SecurityStore(self.db)
        self.db.executescript("""
        CREATE TABLE IF NOT EXISTS research_runs(id TEXT PRIMARY KEY,kind TEXT NOT NULL CHECK(kind IN ('analysis','benchmark','resilience')),created TEXT NOT NULL,owner INTEGER NOT NULL,config TEXT NOT NULL,result TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS human_decisions(id TEXT PRIMARY KEY,run_id TEXT NOT NULL REFERENCES research_runs(id) ON DELETE CASCADE,incident_id TEXT NOT NULL,decision TEXT NOT NULL CHECK(decision IN ('approve for research','reject','modify')),rationale TEXT NOT NULL,modified TEXT NOT NULL,actor INTEGER NOT NULL,created TEXT NOT NULL);
        CREATE INDEX IF NOT EXISTS run_created ON research_runs(created);
        """)
        self.db.commit()
    def permit(self,u,p):
        if not self.auth.authorize(u,p):raise PermissionError("This role does not have permission for this action.")
    def save(self,u,kind,config,result):
        ident=uuid.uuid4().hex;stamp=now()
        with self.db:self.db.execute("INSERT INTO research_runs VALUES(?,?,?,?,?,?)",(ident,kind,stamp,u["id"],js(config),js(result)))
        self.auth.audit(u,"research."+kind,{"run_ref":"RUN-"+ident[:12],"synthetic":True,"seed":config.get("seed")})
        return {"id":ident,"kind":kind,"created":stamp,"config":config,"result":result,"decisions":[]}
    def find(self,ident):
        if not isinstance(ident,str) or len(ident)!=32 or any(c not in "0123456789abcdef" for c in ident):raise ValueError("Invalid run ID.")
        row=self.db.execute("SELECT id,kind,created,config,result FROM research_runs WHERE id=?",(ident,)).fetchone()
        if not row:raise ValueError("Run not found.")
        r=dict(row);r["config"]=json.loads(r["config"]);r["result"]=json.loads(r["result"])
        r["decisions"]=[dict(x) for x in self.db.execute("SELECT id,incident_id,decision,rationale,modified,actor,created FROM human_decisions WHERE run_id=? ORDER BY created,id",(ident,))]
        return r
    def history(self):
        return [dict(r) for r in self.db.execute("SELECT id,kind,created FROM research_runs ORDER BY created DESC,rowid DESC LIMIT 100")]
    def latest(self,kind):
        r=self.db.execute("SELECT id FROM research_runs WHERE kind=? ORDER BY created DESC,rowid DESC LIMIT 1",(kind,)).fetchone()
        return self.find(r["id"]) if r else None
    def health(self):
        folder=Path(self.path).parent if self.path!=":memory:" else ROOT
        return {"uptime_seconds":round(time.monotonic()-self.started),"database":"ok" if self.db.execute("PRAGMA quick_check").fetchone()[0]=="ok" else "review","audit_chain":self.auth.verify_audit(),"logical_cpus":os.cpu_count(),"free_disk_gb":round(shutil.disk_usage(folder).free/1024**3,1),"python":platform.python_version(),"provider":"Deterministic demonstration • no model inference","network":"Loopback only","telemetry":"Disabled"}
    def run(self,u,p):
        self.permit(u,"analyse");seed=integer(p.get("seed",42),0,2**31-1);count=integer(p.get("count",80),10,500)
        mode=p.get("mode","multi")
        if mode not in ("rule","single","multi"):raise ValueError("Choose a deterministic strategy.")
        d=dataset(seed,count);r=analyse(d["cases"],mode)
        return self.save(u,"analysis",{"seed":seed,"count":count,"mode":mode},r)
    def bench(self,u,p):
        self.permit(u,"benchmark");seed=integer(p.get("seed",42),0,2**31-1);count=integer(p.get("count",80),10,500)
        r=benchmark(seed,count);return self.save(u,"benchmark",{"seed":seed,"count":count},r)
    def recover(self,u,p):
        self.permit(u,"resilience");seed=integer(p.get("seed",42),0,2**31-1);svc=text(p.get("failed_service"),80);tampered=p.get("tampered",False)
        if type(tampered) is not bool:raise ValueError("Invalid backup test type.")
        r=simulate_recovery(svc,default_services(),seed,tampered)
        return self.save(u,"resilience",{"seed":seed,"failed_service":svc,"tampered":tampered},r)
    def review(self,u,p):
        self.permit(u,"review");run=self.find(p.get("run_id"));iid=text(p.get("incident_id"),100);decision=p.get("decision")
        valid=(run["kind"]=="analysis" and any(str(x.get("id"))==iid for x in run["result"].get("incidents",[]))) or (run["kind"]=="resilience" and iid in {f"RES-{n+1}" for n in range(len(run["result"].get("recommendations",[])))})
        if not valid:raise ValueError("Choose a synthetic recommendation from this run.")
        if decision not in ("approve for research","reject","modify"):raise ValueError("Choose a research decision.")
        rationale=redact(text(p.get("rationale"),800))["text"];modified=p.get("modified","")
        if decision=="modify":modified=redact(text(modified,800))["text"]
        else:modified=""
        ident=uuid.uuid4().hex
        with self.db:self.db.execute("INSERT INTO human_decisions VALUES(?,?,?,?,?,?,?,?)",(ident,run["id"],iid,decision,rationale,modified,u["id"],now()))
        self.auth.audit(u,"human.review",{"run_ref":"RUN-"+run["id"][:12],"incident_id":iid,"decision":decision})
        return self.find(run["id"])
    def purge(self,u,p):
        self.permit(u,"retention")
        if p.get("confirmation")!="PURGE OLD SYNTHETIC RUNS":raise ValueError("Type PURGE OLD SYNTHETIC RUNS to confirm.")
        days=integer(p.get("days",30),1,365)
        cutoff=(dt.datetime.now(dt.timezone.utc)-dt.timedelta(days=days)).isoformat(timespec="seconds")
        with self.db:
            n=self.db.execute("DELETE FROM research_runs WHERE created<?",(cutoff,)).rowcount
        self.auth.set_retention(u,days)
        self.auth.audit(u,"retention.purge",{"days":days,"deleted_runs":n})
        return {"deleted":n,"days":days,"cutoff":cutoff}
    def trends(self):
        result=[]
        for r in reversed(list(self.db.execute("SELECT id,created,result FROM research_runs WHERE kind='analysis' ORDER BY created DESC,rowid DESC LIMIT 16"))):
            x=json.loads(r["result"]);inc=x.get("incidents",[])
            result.append({"id":r["id"],"created":r["created"],"total":len(inc),"critical":sum(i.get("severity")=="critical" for i in inc),"high":sum(i.get("severity")=="high" for i in inc),"medium":sum(i.get("severity")=="medium" for i in inc),"low":sum(i.get("severity")=="low" for i in inc)})
        return result
    def state(self,u):
        self.permit(u,"view")
        return {"user":u,"permissions":[p for p in PERMS if self.auth.authorize(u,p)],"history":self.history(),"trends":self.trends(),"analysis":self.latest("analysis"),"benchmark":self.latest("benchmark"),"resilience":self.latest("resilience"),"services":default_services(),"retention_days":self.auth.get_retention(),"health":self.health(),"mode":"Deterministic demonstration; synthetic research only"}
class Handler(BaseHTTPRequestHandler):
    server_version="DIRA/0.1"
    def log_message(self,*args):pass
    def allowed(self):
        host=f"127.0.0.1:{self.server.server_port}"
        return self.headers.get("Host")==host and self.headers.get("Origin",f"http://{host}")==f"http://{host}"
    def cookie(self):
        try:c=SimpleCookie(self.headers.get("Cookie",""));return c["dira_session"].value if "dira_session" in c else ""
        except Exception:return ""
    def user(self):
        token=self.cookie();return self.server.ws.auth.session(token) if token else None
    def send(self,status,body,ctype,cookie=None):
        self.send_response(status);self.send_header("Content-Type",ctype);self.send_header("Content-Length",str(len(body)));self.send_header("Cache-Control","no-store");self.send_header("Pragma","no-cache")
        self.send_header("X-Content-Type-Options","nosniff");self.send_header("X-Frame-Options","DENY");self.send_header("Referrer-Policy","no-referrer")
        self.send_header("Content-Security-Policy","default-src 'none'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; font-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'")
        if cookie:self.send_header("Set-Cookie",cookie)
        self.end_headers();self.wfile.write(body)
    def out(self,status,data,cookie=None):self.send(status,js(data).encode("utf-8"),"application/json; charset=utf-8",cookie)
    def setup(self):
        super().setup();self.connection.settimeout(10)
    def do_GET(self):
        with self.server.request_lock:self._get()
    def _get(self):
        if not self.allowed():return self.out(403,{"error":"Local access only."})
        w=self.server.ws;url=urlsplit(self.path);q=parse_qs(url.query)
        try:
            if url.path=="/api/health":return self.out(200,{"app":"DIRA","version":VERSION,"offline":True,"test":self.server.test})
            if url.path=="/api/bootstrap":
                user=self.user()
                return self.out(200,{"initialised":w.auth.has_users(),"authenticated":bool(user),"test":self.server.test,"version":VERSION})
            if url.path.startswith("/api/"):
                user=self.user()
                if not user:return self.out(401,{"error":"Sign in locally first."})
                if url.path=="/api/state":return self.out(200,w.state(user))
                if url.path=="/api/run":
                    w.permit(user,"view");return self.out(200,w.find(q.get("id",[""])[0]))
                if url.path=="/api/audit":
                    w.permit(user,"audit");return self.out(200,{"verified":w.auth.verify_audit(),"entries":w.auth.audit_rows(100)})
                return self.out(404,{"error":"Unknown API endpoint."})
            path="index.html" if url.path=="/" else url.path.lstrip("/")
            if path not in ("index.html","app.js","style.css"):return self.send(404,b"Not found","text/plain")
            mime={"index.html":"text/html","app.js":"text/javascript","style.css":"text/css"}[path]
            return self.send(200,(ROOT/"web"/path).read_bytes(),mime+"; charset=utf-8")
        except PermissionError:return self.out(403,{"error":"This role does not have permission."})
        except (ValueError,KeyError,TypeError) as e:return self.out(400,{"error":str(e)[:280]})
    def do_POST(self):
        with self.server.request_lock:self._post()
    def _post(self):
        if not self.allowed() or self.headers.get("X-Dira-Request")!="local":return self.out(403,{"error":"Local application request required."})
        w=self.server.ws;path=urlsplit(self.path).path
        try:
            length=int(self.headers.get("Content-Length","0"))
            if length<1 or length>131072 or not self.headers.get("Content-Type","").startswith("application/json"):raise ValueError("Invalid JSON request.")
            p=json.loads(self.rfile.read(length))
            if not isinstance(p,dict):raise ValueError("Invalid JSON request.")
            if path=="/api/setup":
                if w.auth.has_users():return self.out(403,{"error":"Local administrator is already configured."})
                if p.get("password")!=p.get("confirm"):raise ValueError("Passwords do not match.")
                u=w.auth.setup(p.get("username"),p.get("password"))
                return self.out(201,{"initialised":True})
            if path=="/api/login":
                a=w.auth.authenticate(p.get("username"),p.get("password"))
                if not a:return self.out(401,{"error":"Sign-in unsuccessful. Check credentials or wait before retrying."})
                token,u=a
                return self.out(200,{"user":u},f"dira_session={token}; Path=/; HttpOnly; SameSite=Strict; Max-Age=28800")
            u=self.user()
            if not u:return self.out(401,{"error":"Sign in locally first."})
            if path=="/api/logout":
                w.auth.logout(self.cookie());return self.out(200,{"logged_out":True},"dira_session=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0")
            if path=="/api/analyse":return self.out(200,w.run(u,p))
            if path=="/api/benchmark":return self.out(200,w.bench(u,p))
            if path=="/api/resilience":return self.out(200,w.recover(u,p))
            if path=="/api/review":return self.out(200,w.review(u,p))
            if path=="/api/redact":
                w.permit(u,"analyse");r=redact(text(p.get("text"),5000));w.auth.audit(u,"privacy.redaction",{"counts":r["counts"]});return self.out(200,r)
            if path=="/api/user":
                w.permit(u,"manage");r=w.auth.create_user(u,p.get("username"),p.get("password"),p.get("role"));return self.out(201,{"user":r})
            if path=="/api/retention":return self.out(200,w.purge(u,p))
            return self.out(404,{"error":"Unknown API endpoint."})
        except PermissionError:return self.out(403,{"error":"This role does not have permission."})
        except (ValueError,KeyError,TypeError,OverflowError) as e:return self.out(400,{"error":str(e)[:300]})
        except Exception:return self.out(500,{"error":"Local operation failed. No external request was made."})
def make_server(port,path,testing=False):
    s=ThreadingHTTPServer(("127.0.0.1",port),Handler);s.request_lock=threading.RLock();s.test=testing;s.ws=Workspace(path);return s
def main():
    p=argparse.ArgumentParser(description="DIR'A local sovereign security research prototype");p.add_argument("--port",type=int,default=8780);p.add_argument("--test-server",action="store_true");p.add_argument("--no-open",action="store_true");p.add_argument("--data-dir",type=Path);args=p.parse_args()
    root=args.data_dir or Path(os.environ.get("LOCALAPPDATA",str(Path.home()/".local"/"share")))/"DiraResearch"
    if not args.test_server:root.mkdir(parents=True,exist_ok=True)
    path=":memory:" if args.test_server else str(root/"dira.sqlite3")
    try:s=make_server(args.port,path,args.test_server)
    except OSError:
        if not args.test_server and not args.no_open:
            from urllib.request import urlopen
            try:
                with urlopen(f"http://127.0.0.1:{args.port}/api/health",timeout=2) as r:h=json.load(r)
                if h.get("app")=="DIRA" and not h.get("test"):webbrowser.open(f"http://127.0.0.1:{args.port}/");return
            except Exception:pass
        raise SystemExit("DIR'A local port unavailable")
    print(f"DIR'A {VERSION} at http://127.0.0.1:{args.port}/ • synthetic research only",flush=True)
    if not args.no_open:threading.Timer(.5,lambda:webbrowser.open(f"http://127.0.0.1:{args.port}/")).start()
    try:s.serve_forever()
    except KeyboardInterrupt:pass
    finally:s.ws.db.close();s.server_close()
if __name__=="__main__":main()
