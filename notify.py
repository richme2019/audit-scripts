#!/usr/bin/env python3
# notify.py — Telegram notification bridge for audit-scripts.
# Sends alerts for critical PII findings, FOFA discoveries, brute-force hits.
# Usage:
#   notify.py test                              — test message
#   notify.py alert <severity> <message>        — critical alert
#   notify.py report                            — send audit report as document
#   notify.py pii <count>                       — send PII summary
import os, sys, json, time, urllib.request, urllib.parse
from pathlib import Path
from datetime import datetime

HERE = Path(__file__).resolve().parent
TOKEN = os.environ.get("AUDIT_TG_BOT_TOKEN", "")
CHAT  = os.environ.get("AUDIT_TG_CHAT_ID", "")


def api(method, timeout=30, **params):
    url = f"https://api.telegram.org/bot{TOKEN}/{method}"
    data = urllib.parse.urlencode(params).encode()
    try:
        with urllib.request.urlopen(url, data=data, timeout=timeout) as r:
            return json.loads(r.read().decode("utf-8", "ignore"))
    except Exception as e:
        print(f"[!] TG API error: {e}", file=sys.stderr)
        return None


def send(text, silent=False):
    for i in range(0, len(text), 3800):
        api("sendMessage", chat_id=CHAT, text=text[i:i+3800],
            disable_notification=silent)


def send_doc(path, caption=""):
    if not os.path.isfile(path):
        send(f"file not found: {path}"); return
    boundary = "----notifyaudit"
    with open(path, "rb") as f:
        body = f.read()
    parts = []
    for k, v in (("chat_id", CHAT), ("caption", caption[:1000])):
        parts.append(f"--{boundary}\r\nContent-Disposition: form-data; name=\"{k}\"\r\n\r\n{v}\r\n".encode())
    fn = os.path.basename(path)
    parts.append((f"--{boundary}\r\nContent-Disposition: form-data; name=\"document\"; "
                  f"filename=\"{fn}\"\r\nContent-Type: text/plain\r\n\r\n").encode())
    parts.append(body); parts.append(f"\r\n--{boundary}--\r\n".encode())
    data = b"".join(parts)
    req = urllib.request.Request(f"https://api.telegram.org/bot{TOKEN}/sendDocument", data=data,
                                 headers={"Content-Type": f"multipart/form-data; boundary={boundary}"})
    try:
        urllib.request.urlopen(req, timeout=60).read()
    except Exception as e:
        print(f"[!] sendDocument error: {e}", file=sys.stderr)


def fmt_alert(severity, msg):
    emoji = {"CRITICAL": "🔴", "HIGH": "🟠", "MEDIUM": "🟡", "LOW": "🟢"}
    return f"{emoji.get(severity, '⚪')} *[{severity}]*\n{msg}"


def cmd_test():
    send(f"✅ audit-scripts notify bridge online\n{datetime.now().isoformat()}")


def cmd_alert(severity, msg):
    send(fmt_alert(severity, msg), silent=(severity not in ("CRITICAL", "HIGH")))


def cmd_report():
    # generate and send report
    import subprocess
    r = subprocess.run(["python3", "audit.py", "report"], cwd=HERE,
                       capture_output=True, text=True, timeout=30)
    if r.stdout:
        send(f"📊 *Audit Report*\n\n{r.stdout.strip()[-3500:]}")


def cmd_pii(count):
    import subprocess
    r = subprocess.run(["python3", "audit.py", "pii"], cwd=HERE,
                       capture_output=True, text=True, timeout=30)
    if r.stdout:
        send(f"🔍 *PII Findings (recent {count})*\n\n{r.stdout.strip()[-3500:]}")


def main():
    if not TOKEN or not CHAT:
        print("missing AUDIT_TG_BOT_TOKEN / AUDIT_TG_CHAT_ID", file=sys.stderr)
        sys.exit(1)

    a = sys.argv[1:]
    if not a or a[0] in ("-h", "--help", "help"):
        print("notify.py test | alert <severity> <msg> | report | pii [count]")
        return
    cmd = a[0]
    if cmd == "test": cmd_test()
    elif cmd == "alert": cmd_alert(a[1] if len(a) > 1 else "LOW", " ".join(a[2:]) if len(a) > 2 else "(no message)")
    elif cmd == "report": cmd_report()
    elif cmd == "pii": cmd_pii(a[1] if len(a) > 1 else "10")
    else: print(f"unknown: {cmd}")


if __name__ == "__main__":
    main()
