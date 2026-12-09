import json, os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlparse
ALLOWED_HOST="jdwddzodccebgaskzpnd.supabase.co"
class H(BaseHTTPRequestHandler):
    def send_json(self, code, obj):
        b=json.dumps(obj).encode(); self.send_response(code); self.send_header("Content-Type","application/json"); self.send_header("Content-Length",str(len(b))); self.end_headers(); self.wfile.write(b)
    def do_GET(self):
        if self.path=="/health": self.send_json(200,{"status":"ok","mode":"dry-run","authenticated_test":False,"allowed_host":ALLOWED_HOST})
        else: self.send_json(404,{"error":"not_found"})
    def do_POST(self):
        if self.path!="/v1/check-destination": return self.send_json(404,{"error":"not_found"})
        n=int(self.headers.get("Content-Length","0")); data=json.loads(self.rfile.read(n) or b"{}")
        host=urlparse(data.get("url","")).hostname
        self.send_json(200 if host==ALLOWED_HOST else 403,{"allowed":host==ALLOWED_HOST,"host":host,"external_request_made":False})
    def log_message(self,*a): pass
HTTPServer(("0.0.0.0",int(os.environ.get("PORT","10000"))),H).serve_forever()
