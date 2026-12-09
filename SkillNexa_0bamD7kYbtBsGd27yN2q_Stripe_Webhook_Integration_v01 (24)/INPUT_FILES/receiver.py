import os, json, hmac, time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from threading import Lock
LOCK = Lock()
TOKEN = os.environ.get('RECEIVER_TOKEN')
class Handler(BaseHTTPRequestHandler):
    def reply(self, code, data):
        body = json.dumps(data).encode(); self.send_response(code); self.send_header('Content-Type','application/json'); self.send_header('Content-Length',str(len(body))); self.end_headers(); self.wfile.write(body)
    def do_POST(self):
        if self.path != '/notify': return self.reply(404, {'error':'route'})
        if not TOKEN or not hmac.compare_digest(self.headers.get('Authorization',''), 'Bearer '+TOKEN): return self.reply(401, {'error':'auth'})
        if Path('receiver_timeout.flag').exists():
            time.sleep(4)
            try: return self.reply(503, {'error':'delayed failure'})
            except (BrokenPipeError, ConnectionResetError): return
        if Path('receiver_fail.flag').exists(): return self.reply(503, {'error':'unavailable'})
        try:
            obj=json.loads(self.rfile.read(int(self.headers['Content-Length'])))
            if not isinstance(obj,dict) or set(obj)!= {'event_id','session_id','customer_email','amount_total','currency'}: raise ValueError()
            if not all(isinstance(obj[k],str) and obj[k] for k in ('event_id','session_id','customer_email','currency')) or type(obj['amount_total']) is not int or obj['amount_total']<=0: raise ValueError()
        except (ValueError,TypeError,KeyError): return self.reply(400, {'error':'payload'})
        with LOCK:
            with open('receipts.jsonl','a',encoding='utf-8') as f: f.write(json.dumps({'received_at':time.time(),'notification':obj})+'\n')
        return self.reply(200, {'received':True})
if __name__=='__main__':
    if not TOKEN: raise SystemExit('Set RECEIVER_TOKEN')
    ThreadingHTTPServer(('127.0.0.1',8766),Handler).serve_forever()
