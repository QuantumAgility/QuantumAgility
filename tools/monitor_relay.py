"""Operator-side notification relay. Reads a JSON batch from stdin."""
import argparse
import json
import os
import smtplib
import ssl
import sys
from email.message import EmailMessage
from urllib.parse import urlsplit
from urllib.request import Request, build_opener, HTTPRedirectHandler

class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self,*args,**kwargs):
        return None

def deliver(batch, channel):
    if not batch["alerts"]:
        return
    body=json.dumps(batch,ensure_ascii=True,separators=(",",":"))
    if channel=="webhook":
        url=os.environ["QA_ALERT_WEBHOOK"]
        parsed=urlsplit(url)
        if parsed.scheme!="https" or not parsed.hostname or parsed.username or parsed.password or parsed.fragment:
            raise ValueError("HTTPS webhook required")
        headers={"Content-Type":"application/json"}
        token=os.environ.get("QA_ALERT_TOKEN")
        if token:
            headers["Authorization"]="Bearer "+token
        with build_opener(NoRedirect()).open(Request(url,data=body.encode(),headers=headers,method="POST"),timeout=10) as response:
            if not 200<=response.status<300:
                raise RuntimeError("delivery rejected")
    elif channel=="email":
        message=EmailMessage()
        message["From"]=os.environ["QA_ALERT_FROM"]
        message["To"]=os.environ["QA_ALERT_TO"]
        message["Subject"]="QuantumAgility monitoring alerts"
        message.set_content(body)
        with smtplib.SMTP_SSL(os.environ["QA_ALERT_SMTP_HOST"],int(os.environ.get("QA_ALERT_SMTP_PORT","465")),timeout=10,context=ssl.create_default_context()) as smtp:
            if os.environ.get("QA_ALERT_SMTP_USER"):
                smtp.login(os.environ["QA_ALERT_SMTP_USER"],os.environ["QA_ALERT_SMTP_PASSWORD"])
            if smtp.send_message(message):
                raise RuntimeError("recipient rejected")
    else:
        raise ValueError("unknown channel")

def main():
    parser=argparse.ArgumentParser()
    parser.add_argument("channel",choices=("email","webhook"))
    args=parser.parse_args()
    try:
        raw=sys.stdin.buffer.read(1048577)
        if len(raw)>1048576:
            raise ValueError("batch too large")
        batch=json.loads(raw)
        if type(batch["next_cursor"]) is not int or batch["next_cursor"]<0 or not isinstance(batch["alerts"],list) or len(batch["alerts"])>100:
            raise ValueError("invalid batch")
        deliver(batch,args.channel)
        print(batch["next_cursor"])
    except Exception as exc:
        print("Delivery failed: "+type(exc).__name__,file=sys.stderr)
        return 1
    return 0

if __name__=="__main__":
    sys.exit(main())
