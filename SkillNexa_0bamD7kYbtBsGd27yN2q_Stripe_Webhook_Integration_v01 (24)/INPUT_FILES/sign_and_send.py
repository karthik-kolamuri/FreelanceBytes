import os, sys, json, hmac, hashlib, time, urllib.request, urllib.error
from datetime import datetime, timezone
from pathlib import Path
BASE=Path(__file__).resolve().parent
CASES='valid duplicate bad_signature stale future malformed wrong_type unpaid mismatch missing receiver_failure timeout'.split()
def build(case):
    e=json.loads((BASE/'events'/('event4.json' if case=='unpaid' else 'event2.json' if case=='receiver_failure' else 'event3.json' if case=='timeout' else 'event1.json')).read_text())
    if case not in ('valid','duplicate'): e['id']+='_'+case
    if case=='wrong_type': e['type']='checkout.session.expired'
    if case=='mismatch': e['data']['object']['amount_total']+=1
    if case=='missing': del e['data']['object']['currency']
    raw=b'{broken' if case=='malformed' else json.dumps(e,separators=(',',':')).encode()
    ts=int(time.time())+(-600 if case=='stale' else 600 if case=='future' else 0)
    sig=hmac.new(os.environ['STRIPE_WEBHOOK_SECRET'].encode(),str(ts).encode()+b'.'+raw,hashlib.sha256).hexdigest()
    if case=='bad_signature': sig='0'*64
    return raw,f't={ts},v1={sig}'
def main():
    case=sys.argv[1]
    retry = '--retry' in sys.argv[2:]
    if case not in CASES: raise SystemExit('Choose: '+', '.join(CASES))
    raw,sig=build(case)
    flag=Path('receiver_fail.flag' if case=='receiver_failure' else 'receiver_timeout.flag') if case in ('receiver_failure','timeout') else None
    if flag and not retry: flag.touch()
    try:
        req=urllib.request.Request('http://127.0.0.1:8765/webhook',data=raw,headers={'Content-Type':'application/json','Stripe-Signature':sig})
        try:
            with urllib.request.urlopen(req,timeout=10) as res: code,body=res.status,res.read().decode()
        except urllib.error.HTTPError as err: code,body=err.code,err.read().decode()
        print(json.dumps({'timestamp_utc':datetime.now(timezone.utc).isoformat(),'case':case,'http_status':code,'body':body}))
    finally:
        if flag: flag.unlink(missing_ok=True)
if __name__=='__main__': main()
