import json,unittest,threading,queue,http.client
from server import make_server
from security import redact

class LocalHTTPTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        ready=queue.Queue()
        def serve():
            server=make_server(0,":memory:",True);ready.put(server);server.serve_forever();server.ws.db.close();server.server_close()
        cls.thread=threading.Thread(target=serve,daemon=True);cls.thread.start();cls.server=ready.get(timeout=10);cls.port=cls.server.server_port
    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown();cls.thread.join(timeout=5)
    def req(self,path,data=None,cookie="",extra=None):
        h={"Host":f"127.0.0.1:{self.port}"}
        if data is not None:h.update({"Content-Type":"application/json","X-Dira-Request":"local"})
        if cookie:h["Cookie"]=cookie
        if extra:h.update(extra)
        c=http.client.HTTPConnection("127.0.0.1",self.port,timeout=15)
        c.request("GET" if data is None else "POST",path,None if data is None else json.dumps(data),h)
        r=c.getresponse();body=json.loads(r.read());meta=dict(r.getheaders());status=r.status;c.close();return status,body,meta
    def test_full_workflow_and_permissions(self):
        self.assertEqual(self.req("/api/state")[0],401)
        self.assertEqual(self.req("/api/bootstrap",extra={"Host":"bad.example"})[0],403)
        self.assertEqual(self.req("/api/setup",{"username":"test_admin","password":"synthetic_password_2026","confirm":"synthetic_password_2026"},extra={"Origin":"https://example.invalid"})[0],403)
        self.assertEqual(self.req("/api/setup",{"username":"test_admin","password":"synthetic_password_2026","confirm":"synthetic_password_2026"})[0],201)
        self.assertEqual(self.req("/api/setup",{"username":"other","password":"synthetic_password_2026","confirm":"synthetic_password_2026"})[0],403)
        code,x,h=self.req("/api/login",{"username":"test_admin","password":"synthetic_password_2026"})
        self.assertEqual(code,200);self.assertIn("HttpOnly",h["Set-Cookie"]);self.assertIn("SameSite=Strict",h["Set-Cookie"])
        cookie=h["Set-Cookie"].split(";")[0]
        self.assertEqual(self.req("/api/state",cookie=cookie)[1]["user"]["role"],"admin")
        code,x,h=self.req("/api/analyse",{"seed":42,"count":20,"mode":"multi"},cookie)
        self.assertEqual(code,200);self.assertEqual(len(x["result"]["agents"]),7);run=x["id"];incident=x["result"]["incidents"][0]["id"]
        self.assertEqual(self.req("/api/review",{"run_id":run,"incident_id":incident,"decision":"modify","rationale":"synthetic exercise","modified":"Review fictional logs"},cookie)[0],200)
        self.assertEqual(self.req("/api/benchmark",{"seed":42,"count":20},cookie)[0],200)
        code,x,h=self.req("/api/resilience",{"failed_service":"identity","seed":42,"tampered":True},cookie)
        self.assertEqual(code,200);self.assertEqual(x["result"]["backup"]["status"],"tampered")
        self.assertEqual(self.req("/api/review",{"run_id":x["id"],"incident_id":"RES-1","decision":"reject","rationale":"Test only"},cookie)[0],200)
        self.assertEqual(self.req("/api/retention",{"days":30,"confirmation":"wrong"},cookie)[0],400)
        self.assertEqual(self.req("/api/retention",{"days":30,"confirmation":"PURGE OLD SYNTHETIC RUNS"},cookie)[0],200)
        self.assertTrue(self.req("/api/audit",cookie=cookie)[1]["verified"])
        self.assertEqual(self.req("/api/user",{"username":"test_viewer","password":"synthetic_viewer_2026","role":"viewer"},cookie)[0],201)
        code,x,h=self.req("/api/login",{"username":"test_viewer","password":"synthetic_viewer_2026"});viewer=h["Set-Cookie"].split(";")[0]
        self.assertEqual(self.req("/api/state",cookie=viewer)[0],200)
        for path in ("/api/analyse","/api/benchmark","/api/resilience","/api/review","/api/retention","/api/user","/api/redact"):
            self.assertEqual(self.req(path,{},viewer)[0],403,path)
        self.assertEqual(self.req("/api/audit",cookie=viewer)[0],403)
        self.assertEqual(self.req("/api/logout",{},viewer)[0],200)
        self.assertEqual(self.req("/api/state",cookie=viewer)[0],401)
    def test_redaction_trailing_punctuation(self):
        r=redact("Synthetic demo@example.invalid 192.0.2.4, +1 202 555 0142.")
        self.assertEqual(r["counts"].get("phone"),1)
        self.assertNotIn("555 0142",r["text"])

if __name__=="__main__":unittest.main()
