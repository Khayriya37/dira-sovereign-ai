"""Local authentication, RBAC and tamper-evident audit for DIR'A."""
from __future__ import annotations
import contextlib, datetime, hashlib, hmac, ipaddress, json, re, secrets, sqlite3, time
from typing import Any

PBKDF2_ITERATIONS=600_000
SESSION_SECONDS=8*3600
RATE_WINDOW=300
RATE_USER_MAX=5
RATE_GLOBAL_MAX=30
RATE_BUCKETS_MAX=512
GENESIS="0"*64
USERNAME=re.compile(r"[A-Za-z0-9_.-]{3,40}\Z")
ACTION=re.compile(r"[A-Za-z0-9_.:-]{1,80}\Z")
SESSION_TOKEN=re.compile(r"[A-Za-z0-9_-]{40,100}\Z")
PERMISSIONS={
 "admin":frozenset(("view","analyse","benchmark","resilience","review","manage","audit","retention")),
 "analyst":frozenset(("view","analyse","benchmark","resilience")),
 "reviewer":frozenset(("view","review")), "viewer":frozenset(("view",))
}
SECRET_PAIR=re.compile(r"""(?i)(?<![\w])(?:password|passwd|pwd|secret|client[_ -]?secret|access[_ -]?token|refresh[_ -]?token|api[_ -]?key|authorization)\s*[:=]\s*(?:"[^"\r\n]*"|'[^'\r\n]*'|(?:Bearer\s+)?[^\s,;}\]]+)""")
SECRET_TOKEN=re.compile(r"(?i)(?:\bBearer\s+[A-Za-z0-9._~+/=-]{12,}|\b(?:sk-(?:proj-)?|gh[pousr]_|github_pat_|xox[baprs]-|AKIA)[A-Za-z0-9_/-]{12,}\b)")
EMAIL=re.compile(r"(?<![\w.+-])[A-Za-z0-9.!#$%&'*+/=?^_\x60{|}~-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+\b")
IPV4=re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])")
IPV6=re.compile(r"(?<![\w:])(?:[0-9a-fA-F]{0,4}:){2,7}[0-9a-fA-F]{0,4}(?![\w:])")
PHONE=re.compile(r"(?<![\w\d.])(?:\+973[ .-]?\d{4}[ .-]?\d{4}|\+[1-9]\d{0,2}(?:[ .-]?\d){7,12}|(?:[36]\d{3})[ .-]?\d{4})(?![\w\d])")
IDNUM=re.compile(r"(?<![\w\d])\d{9}(?![\w\d])")
OPAQUE=re.compile(r"(?<![A-Za-z0-9_-])(?=[A-Za-z0-9_-]{28,}(?![A-Za-z0-9_-]))(?=[A-Za-z0-9_-]*[A-Za-z])(?=[A-Za-z0-9_-]*\d)[A-Za-z0-9_-]{28,}(?![A-Za-z0-9_-])")
PEM=re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----")
SENSITIVE_KEY=re.compile(r"(?i)(passw|passwd|secret|token|credential|api.?key|auth.?header|cookie|prompt|input|payload|raw|content|response.?text|output.?text|document|message|body|data.?text)")

def redact(text: str) -> dict[str, Any]:
    """Mask common synthetic identifiers/credentials. Not anonymization."""
    if not isinstance(text,str): raise ValueError("Text must be a string.")
    if len(text)>200_000: raise ValueError("Text exceeds the local redaction limit.")
    counts={}
    def replace(pattern,kind,source,validate=None):
        def sub(match):
            value=match.group(0)
            if validate and not validate(value): return value
            counts[kind]=counts.get(kind,0)+1
            return f"[{kind.upper()}]"
        return pattern.sub(sub,source)
    def ip(value,version):
        try: return ipaddress.ip_address(value).version==version
        except ValueError: return False
    for pattern,kind in ((PEM,"secret"),(SECRET_PAIR,"secret"),(SECRET_TOKEN,"secret"),(EMAIL,"email")):
        text=replace(pattern,kind,text)
    text=replace(IPV4,"ipv4",text,lambda v:ip(v,4))
    text=replace(IPV6,"ipv6",text,lambda v:ip(v,6))
    for pattern,kind in ((PHONE,"phone"),(IDNUM,"identifier"),(OPAQUE,"opaque_token")):
        text=replace(pattern,kind,text)
    return {"text":text,"counts":counts}

def _canonical(value): return json.dumps(value,sort_keys=True,ensure_ascii=False,separators=(",",":"),allow_nan=False)
def _clean_detail(value,depth=0):
    if depth>4: return "[OMITTED]"
    if isinstance(value,dict):
        result={}
        for key,item in list(value.items())[:30]:
            key=redact(str(key)[:128])["text"]
            result[key]="[REDACTED]" if SENSITIVE_KEY.search(key) else _clean_detail(item,depth+1)
        return result
    if isinstance(value,(tuple,list)): return [_clean_detail(item,depth+1) for item in value[:30]]
    if isinstance(value,str):
        return "[OVERSIZE OMITTED]" if len(value)>200_000 else redact(value)["text"][:512]
    if value is None or isinstance(value,(bool,int)): return value
    if isinstance(value,float): return value if float("-inf")<value<float("inf") else None
    return "[OMITTED]"

def _utc(): return datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="microseconds")
def _hash_password(password,salt,iterations): return hashlib.pbkdf2_hmac("sha256",password.encode("utf-8"),salt,iterations)
def _normal_username(username):
    if not isinstance(username,str) or not USERNAME.fullmatch(username):
        raise ValueError("Username must use 3-40 letters, digits, dots, dashes or underscores.")
    return username.lower()
def _validate_password(password):
    if not isinstance(password,str) or not 12<=len(password)<=256: raise ValueError("Use a password with 12-256 characters.")
    try: password.encode("utf-8")
    except UnicodeEncodeError: raise ValueError("Invalid password text.") from None
    return password
def authorize(user,permission):
    """Only call with an identity from a verified session, not client fields."""
    if not isinstance(user,dict) or not isinstance(permission,str): return False
    role=user.get("role")
    return isinstance(role,str) and permission in PERMISSIONS.get(role,frozenset())

class SecurityStore:
    def __init__(self,db:sqlite3.Connection):
        self.db=db
        self.db.row_factory=sqlite3.Row
        self.db.execute("PRAGMA foreign_keys=ON")
        self.db.executescript("""
        CREATE TABLE IF NOT EXISTS security_users (
          id INTEGER PRIMARY KEY AUTOINCREMENT, username TEXT NOT NULL UNIQUE COLLATE NOCASE,
          password_hash BLOB NOT NULL, salt BLOB NOT NULL,
          iterations INTEGER NOT NULL CHECK(iterations>=100000),
          role TEXT NOT NULL CHECK(role IN ('admin','analyst','reviewer','viewer')), created_at TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS security_sessions (
          token_hash TEXT PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES security_users(id) ON DELETE CASCADE,
          created REAL NOT NULL, expires REAL NOT NULL);
        CREATE INDEX IF NOT EXISTS security_sessions_expiry ON security_sessions(expires);
        CREATE TABLE IF NOT EXISTS security_login_rate (
          bucket TEXT PRIMARY KEY, window_start REAL NOT NULL, failures INTEGER NOT NULL CHECK(failures>=0));
        CREATE TABLE IF NOT EXISTS security_audit (
          id INTEGER PRIMARY KEY, timestamp TEXT NOT NULL, actor TEXT NOT NULL, action TEXT NOT NULL,
          detail TEXT NOT NULL, prev_hash TEXT NOT NULL, entry_hash TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS security_audit_head (
          singleton INTEGER PRIMARY KEY CHECK(singleton=1), last_id INTEGER NOT NULL, entry_hash TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS security_settings (key TEXT PRIMARY KEY,value TEXT NOT NULL);
        """)
        with self._atomic():
            self.db.execute("INSERT OR IGNORE INTO security_audit_head VALUES (1,0,?)",(GENESIS,))
            self.db.execute("INSERT OR IGNORE INTO security_settings VALUES ('retention_days','30')")
        self._dummy_salt=secrets.token_bytes(16)
        self._dummy_hash=secrets.token_bytes(32)

    @contextlib.contextmanager
    def _atomic(self):
        if self.db.in_transaction:
            name="dira_"+secrets.token_hex(6)
            self.db.execute("SAVEPOINT "+name)
            try: yield
            except BaseException:
                self.db.execute("ROLLBACK TO "+name)
                self.db.execute("RELEASE "+name)
                raise
            else: self.db.execute("RELEASE "+name)
        else:
            self.db.execute("BEGIN IMMEDIATE")
            try: yield
            except BaseException:
                self.db.rollback()
                raise
            else: self.db.commit()

    @staticmethod
    def _public(row): return {"id":int(row["id"]),"username":row["username"],"role":row["role"]}
    def _current(self,actor):
        if not isinstance(actor,dict) or not isinstance(actor.get("id"),int): return None
        row=self.db.execute("SELECT id,username,role FROM security_users WHERE id=?",(actor["id"],)).fetchone()
        if not row: return None
        stored=self._public(row)
        return stored if actor.get("username")==stored["username"] and actor.get("role")==stored["role"] else None
    def authorize(self,user,permission): return authorize(self._current(user),permission)
    def has_users(self): return self.db.execute("SELECT 1 FROM security_users LIMIT 1").fetchone() is not None

    def _new_user(self,username,password,role):
        username=_normal_username(username)
        password=_validate_password(password)
        if not isinstance(role,str) or role not in PERMISSIONS: raise ValueError("Unknown role.")
        salt=secrets.token_bytes(16)
        digest=_hash_password(password,salt,PBKDF2_ITERATIONS)
        try:
            cur=self.db.execute("INSERT INTO security_users(username,password_hash,salt,iterations,role,created_at) VALUES (?,?,?,?,?,?)",(username,digest,salt,PBKDF2_ITERATIONS,role,_utc()))
        except sqlite3.IntegrityError: raise ValueError("Username is unavailable.") from None
        return {"id":int(cur.lastrowid),"username":username,"role":role}
    def setup(self,username,password):
        with self._atomic():
            if self.has_users(): raise ValueError("Initial setup is already complete.")
            result=self._new_user(username,password,"admin")
            self.audit(result,"setup_admin",{"role":"admin"})
            return result
    def create_user(self,actor,username,password,role):
        with self._atomic():
            if not self.authorize(actor,"manage"): raise PermissionError("Account management requires admin permission.")
            result=self._new_user(username,password,role)
            self.audit(actor,"create_user",{"username":result["username"],"role":result["role"]})
            return result


    @staticmethod
    def _bucket(username): return hashlib.sha256(username.encode("utf-8")).hexdigest()
    def _rate_count(self,bucket,now):
        row=self.db.execute("SELECT window_start,failures FROM security_login_rate WHERE bucket=?",(bucket,)).fetchone()
        return int(row["failures"]) if row and 0<=now-row["window_start"]<RATE_WINDOW else 0
    def _prune_rates(self,now):
        self.db.execute("DELETE FROM security_login_rate WHERE window_start<=? OR window_start>?",(now-RATE_WINDOW,now))
        n=self.db.execute("SELECT COUNT(*) FROM security_login_rate").fetchone()[0]
        if n>=RATE_BUCKETS_MAX-1:
            self.db.execute("DELETE FROM security_login_rate WHERE bucket IN (SELECT bucket FROM security_login_rate WHERE bucket!='global' ORDER BY window_start,bucket LIMIT ?)",(n-RATE_BUCKETS_MAX+2,))
    def _fail(self,bucket,now):
        self.db.execute("""INSERT INTO security_login_rate VALUES(?,?,1)
            ON CONFLICT(bucket) DO UPDATE SET failures=CASE WHEN ?-window_start>=? OR ?<window_start THEN 1 ELSE failures+1 END,
            window_start=CASE WHEN ?-window_start>=? OR ?<window_start THEN ? ELSE window_start END""",
            (bucket,now,now,RATE_WINDOW,now,now,RATE_WINDOW,now,now))
    def authenticate(self,username,password):
        # No raw attempted username/password persisted/audited.
        try: normalized=_normal_username(username)
        except ValueError: normalized="!invalid-format"
        valid_username=isinstance(username,str) and USERNAME.fullmatch(username) is not None
        valid_password=isinstance(password,str) and 12<=len(password)<=256
        candidate=password if valid_password else "invalid-password-format"
        bucket=self._bucket(normalized); now=time.time()
        with self._atomic():
            self._prune_rates(now)
            if self._rate_count(bucket,now)>=RATE_USER_MAX or self._rate_count("global",now)>=RATE_GLOBAL_MAX: return None
            row=self.db.execute("SELECT * FROM security_users WHERE username=?",(normalized,)).fetchone() if valid_username else None
            try:
                if row:
                    candidate_hash=_hash_password(candidate,row["salt"],row["iterations"])
                    valid=hmac.compare_digest(candidate_hash,row["password_hash"]) and valid_password
                else:
                    hmac.compare_digest(_hash_password(candidate,self._dummy_salt,PBKDF2_ITERATIONS),self._dummy_hash)
                    valid=False
            except UnicodeEncodeError: valid=False
            if not valid:
                self._fail(bucket,now)
                self._fail("global",now)
                self.audit(None,"login_denied",{"reason":"invalid_credentials"})
                return None
            self.db.execute("DELETE FROM security_login_rate WHERE bucket=?",(bucket,))
            self.db.execute("DELETE FROM security_sessions WHERE expires<=?",(now,))
            # Keep seven earlier sessions plus this session at most.
            self.db.execute("""DELETE FROM security_sessions WHERE user_id=? AND token_hash IN
                (SELECT token_hash FROM security_sessions WHERE user_id=? ORDER BY created DESC,token_hash DESC LIMIT -1 OFFSET 7)""",
                (row["id"],row["id"]))
            token=secrets.token_urlsafe(32)
            digest=hashlib.sha256(token.encode("ascii")).hexdigest()
            self.db.execute("INSERT INTO security_sessions VALUES(?,?,?,?)",(digest,row["id"],now,now+SESSION_SECONDS))
            result=self._public(row)
            self.audit(result,"login",{"role":result["role"]})
            return token,result

    @staticmethod
    def _token_hash(token):
        if not isinstance(token,str) or not SESSION_TOKEN.fullmatch(token): return None
        return hashlib.sha256(token.encode("ascii")).hexdigest()
    def session(self,token):
        digest=self._token_hash(token)
        if digest is None: return None
        now=time.time()
        row=self.db.execute("""SELECT u.id,u.username,u.role,s.expires,s.created FROM security_sessions s
            JOIN security_users u ON u.id=s.user_id WHERE s.token_hash=?""",(digest,)).fetchone()
        if not row: return None
        if row["expires"]<=now or row["created"]>now+60:
            with self._atomic(): self.db.execute("DELETE FROM security_sessions WHERE token_hash=?",(digest,))
            return None
        return self._public(row)
    def logout(self,token):
        digest=self._token_hash(token)
        if digest is None: return
        with self._atomic():
            user=self.session(token)
            self.db.execute("DELETE FROM security_sessions WHERE token_hash=?",(digest,))
            if user: self.audit(user,"logout",{})

    @staticmethod
    def _entry_hash(entry):
        data={key:entry[key] for key in ("id","timestamp","actor","action","detail","prev_hash")}
        return hashlib.sha256(_canonical(data).encode("utf-8")).hexdigest()
    def audit(self,actor,action,detail):
        """Metadata only; no prompt/document bodies. Local chain not immutable."""
        if not isinstance(action,str) or not ACTION.fullmatch(action): raise ValueError("Invalid audit action.")
        actor_name="anonymous"
        if isinstance(actor,dict):
            current=self._current(actor)
            if current: actor_name=current["username"]
        elif isinstance(actor,str) and USERNAME.fullmatch(actor): actor_name=redact(actor)["text"]
        detail_text=_canonical(_clean_detail(detail))
        if len(detail_text)>8192: detail_text=_canonical({"note":"detail exceeded audit metadata limit"})
        with self._atomic():
            head=self.db.execute("SELECT last_id,entry_hash FROM security_audit_head WHERE singleton=1").fetchone()
            tail=self.db.execute("SELECT id,entry_hash FROM security_audit ORDER BY id DESC LIMIT 1").fetchone()
            previous_id=int(tail["id"]) if tail else 0; previous_hash=tail["entry_hash"] if tail else GENESIS
            if not head or head["last_id"]!=previous_id or not hmac.compare_digest(str(head["entry_hash"]),str(previous_hash)):
                raise RuntimeError("Audit integrity mismatch; stop and review local database.")
            entry=dict(id=previous_id+1,timestamp=_utc(),actor=actor_name,action=action,detail=detail_text,prev_hash=previous_hash)
            digest=self._entry_hash(entry)
            self.db.execute("INSERT INTO security_audit VALUES(?,?,?,?,?,?,?)",(entry["id"],entry["timestamp"],entry["actor"],entry["action"],entry["detail"],entry["prev_hash"],digest))
            self.db.execute("UPDATE security_audit_head SET last_id=?,entry_hash=? WHERE singleton=1",(entry["id"],digest))
            return {**entry,"entry_hash":digest}
    def audit_rows(self,limit=100):
        try: limit=min(1000,max(1,int(limit)))
        except (TypeError,ValueError,OverflowError): limit=100
        return [dict(row) for row in self.db.execute("SELECT * FROM security_audit ORDER BY id DESC LIMIT ?",(limit,))]
    def verify_audit(self):
        try:
            previous_id=0; previous_hash=GENESIS
            for row in self.db.execute("SELECT * FROM security_audit ORDER BY id"):
                if row["id"]!=previous_id+1 or not hmac.compare_digest(row["prev_hash"],previous_hash): return False
                if not hmac.compare_digest(row["entry_hash"],self._entry_hash(row)): return False
                previous_id=row["id"]; previous_hash=row["entry_hash"]
            head=self.db.execute("SELECT last_id,entry_hash FROM security_audit_head WHERE singleton=1").fetchone()
            return bool(head and head["last_id"]==previous_id and hmac.compare_digest(head["entry_hash"],previous_hash))
        except (sqlite3.Error,TypeError,ValueError,UnicodeError): return False

    def get_retention(self):
        """Policy metadata in days; workload purging handled by parent app."""
        return int(self.db.execute("SELECT value FROM security_settings WHERE key='retention_days'").fetchone()[0])
    def set_retention(self,actor,days):
        with self._atomic():
            if not self.authorize(actor,"retention"): raise PermissionError("Retention settings require admin permission.")
            if isinstance(days,bool) or not isinstance(days,int) or not 1<=days<=365: raise ValueError("Retention days must be between 1 and 365.")
            self.db.execute("UPDATE security_settings SET value=? WHERE key='retention_days'",(str(days),))
            self.audit(actor,"retention_policy",{"days":days,"note":"policy setting only; workload purging managed separately"})
            return days
