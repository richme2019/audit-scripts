#!/usr/bin/env python3
# tg_listener.py — @scangod_bot audit bot / Claude Code takeover bridge.
# Long-polls Telegram getUpdates. Slash commands dispatch audit.py functions;
# ANY free-form text is handed to the Claude Code CLI (agentic, runs in
# /root/audit-scripts) which interprets the instruction, acts on the box,
# and replies. Restricted to the configured AUDIT_TG_CHAT_ID.
# Runs as the `tg-audit-listener` systemd service.
import os, sys, json, time, subprocess, urllib.request, urllib.parse
from datetime import datetime

TOKEN = os.environ.get("AUDIT_TG_BOT_TOKEN", "")
CHAT  = str(os.environ.get("AUDIT_TG_CHAT_ID", ""))
ADIR  = os.environ.get("AUDIT_DIR", "/root/audit-scripts")
API   = f"https://api.telegram.org/bot{TOKEN}"
CLAUDE_TIMEOUT = int(os.environ.get("TG_CLAUDE_TIMEOUT", "900"))

def api(method, timeout=70, **params):
    data = urllib.parse.urlencode(params).encode()
    try:
        with urllib.request.urlopen(f"{API}/{method}", data=data, timeout=timeout) as r:
            return json.loads(r.read().decode("utf-8", "ignore"))
    except Exception as e:
        return {"ok": False, "error": str(e)}

def send(text):
    text = text or "(no output)"
    for i in range(0, len(text), 3800):
        api("sendMessage", chat_id=CHAT, text=text[i:i+3800])

def send_doc(path, caption=""):
    if not os.path.isfile(path):
        send(f"file not found: {path}"); return
    boundary = "----audittg"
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
    req = urllib.request.Request(f"{API}/sendDocument", data=data,
                                 headers={"Content-Type": f"multipart/form-data; boundary={boundary}"})
    try:
        urllib.request.urlopen(req, timeout=120).read()
    except Exception as e:
        send(f"sendDocument failed: {e}")

def sh(cmd, bg=False, timeout=120):
    if bg:
        with open(f"{ADIR}/tg_cmd.log", "a") as lg:
            lg.write(f"\n--- {datetime.now()} ---\n")
            subprocess.Popen(cmd, shell=True, cwd=ADIR, stdout=lg, stderr=subprocess.STDOUT)
        return f"Background started: {cmd}"
    try:
        r = subprocess.run(cmd, shell=True, cwd=ADIR, capture_output=True, text=True, timeout=timeout)
        return ((r.stdout or "") + (r.stderr or "")).strip()[-3500:] or "(no output)"
    except subprocess.TimeoutExpired:
        return f"(timeout {timeout}s — try background mode)"

def audit_cmd(subcmd):
    """Run an audit.py subcommand and return output."""
    return sh(f"python3 audit.py {subcmd}")

def show_status():
    """Show comprehensive audit status."""
    stats = sh("python3 audit.py stats 2>&1")
    recent = sh("python3 audit.py report 2>&1 | head -40")
    return f"📊 *Audit Status*\n\n{stats}\n\n📋 *Recent Activity:*\n{recent}"

def show_pii():
    """Show recent PII findings."""
    return audit_cmd("pii 2>&1 | head -50")

def claude(instruction, reset=False):
    """Hand free-form instruction to Claude Code CLI (agentic, session-persistent, JSON stats).

    Self-healing sessions: the stored id is persisted only AFTER a successful run
    (using the real session_id Claude reports), and a dead --resume falls back to a
    fresh session, so the bot never gets stuck on 'No conversation found'.
    """
    import uuid
    env = dict(os.environ); env["IS_SANDBOX"] = "1"
    session_file = os.path.join(ADIR, ".claude_session_id")
    base = ["--dangerously-skip-permissions", "--effort", "max", "--output-format", "json"]
    ctx = ("\n\n(context: you are the audit ops assistant on the fintech audit VPS, "
           "cwd=/home/audit/audit-scripts. Tools: Read/Grep/Bash/Write. Main tool: audit.py "
           "(FOFA recon, AD brute force, Ventureprise PII extraction, SOAP/WCF service "
           "exploitation, SQLite reports). Config: config.sh. DB: results.db. Logs: logs/. "
           "Respond in English, concise. For long-running tasks use nohup background and explain.)")

    resume_id = None
    if not reset and os.path.exists(session_file):
        try:
            with open(session_file) as f:
                resume_id = f.read().strip() or None
        except OSError:
            resume_id = None

    def build(resume):
        if resume:
            return ["claude", "--resume", resume] + base + ["-p", instruction.strip()], None
        nid = str(uuid.uuid4())
        return ["claude", "--session-id", nid] + base + ["-p", instruction.strip() + ctx], nid

    def run(cmd):
        r = subprocess.run(cmd, cwd=ADIR, env=env, capture_output=True, text=True, timeout=CLAUDE_TIMEOUT)
        return ((r.stdout or "") + (r.stderr or "")).strip()

    def is_dead_session(raw):
        low = raw.lower()
        return ("no conversation found" in low or "no session found" in low
                or ("session id" in low and "not found" in low))

    try:
        cmd, new_id = build(resume_id)
        raw = run(cmd)

        if resume_id and is_dead_session(raw):
            try:
                os.remove(session_file)
            except OSError:
                pass
            cmd, new_id = build(None)
            raw = run(cmd)

        try:
            data = json.loads(raw)
        except json.JSONDecodeError:
            if "session limit" in raw.lower() or "usage limit" in raw.lower():
                return "Claude session limit reached:\n" + raw[-800:]
            return raw[-3800:] or "(claude no output)"

        if data.get("is_error"):
            return f"Claude error: {data.get('result', 'unknown')[:1500]}"

        sid = data.get("session_id") or new_id or resume_id
        if sid:
            try:
                with open(session_file, "w") as f:
                    f.write(sid)
            except OSError:
                pass

        result = data.get("result", "(no output)")

        # Stats
        usage = data.get("usage", {})
        mu = data.get("modelUsage", {})
        dur = data.get("duration_ms", 0)
        api_dur = data.get("duration_api_ms", 0)
        cost = data.get("total_cost_usd", 0)
        turns = data.get("num_turns", 1)
        cache = usage.get("cache_read_input_tokens", 0)
        inp = usage.get("input_tokens", 0)
        out = usage.get("output_tokens", 0)

        # Model breakdown line
        models = []
        for name, m in sorted(mu.items()):
            short = name.replace("deepseek-", "").replace("claude-", "")
            models.append(f"{short}: {m['inputTokens']:,}->{m['outputTokens']:,}")

        footer = (
            f"\n\n---\n"
            f"Tokens: {inp:,} in / {out:,} out"
        )
        if cache > 0:
            footer += f" | Cache: {cache:,}"
        footer += (
            f"\nTime: {dur/1000:.1f}s wall / {api_dur/1000:.1f}s api"
            f" | Cost: ${cost:.4f}"
            f" | Turns: {turns}"
            f"\n" + " | ".join(models)
        )

        max_result = 3700 - len(footer)
        if len(result) > max_result:
            result = result[:max_result] + "\n...(truncated)"
        return result + footer

    except subprocess.TimeoutExpired:
        return f"(claude timeout {CLAUDE_TIMEOUT}s)"
    except FileNotFoundError:
        return "claude CLI not installed on this VPS"

HELP = """@scangod_bot — fintech audit bot (operator only):

/status — audit stats overview (targets, leads, creds, recent activity)
/fofa <region> — FOFA recon for region (HK|MO|SG|EU|ALL)
/brute <domain> — AD credential brute force (fotocine|westcom)
/vp <ref-start> [ref-end] — Ventureprise lead extraction by ref range
/report — latest audit report
/pii — recent PII findings
/reset — reset Claude conversation context
/cron — cron job status
/ps — running processes
/export — export latest dump to Telegram
Any other text → Claude Code CLI takes over in /root/audit-scripts"""

def handle(text):
    t = text.strip(); low = t.lower()
    if low in ("/start", "/help"): return HELP
    if low.startswith("/status"): return show_status()
    if low.startswith("/fofa"):
        region = t[5:].strip() or "HK"
        return audit_cmd(f"fofa --region {region} --probe 2>&1 | tail -80")
    if low.startswith("/brute"):
        domain = t[6:].strip() or "fotocine"
        return audit_cmd(f"brute --target {domain} 2>&1 | tail -40")
    if low.startswith("/vp"):
        parts = t[3:].strip().split()
        if len(parts) >= 2:
            return audit_cmd(f"ventureprise --ref-start {parts[0]} --ref-end {parts[1]} 2>&1 | tail -80")
        elif len(parts) == 1:
            return audit_cmd(f"ventureprise --ref-start {parts[0]} --count 20 2>&1 | tail -80")
        return audit_cmd("ventureprise --ref-start WS850000 --count 20 2>&1 | tail -80")
    if low.startswith("/report"): return audit_cmd("report 2>&1 | tail -60")
    if low.startswith("/pii"): return show_pii()
    if low.startswith("/cron"): return sh("systemctl status tg-audit-listener --no-pager 2>&1; echo '---'; crontab -l 2>&1")
    if low.startswith("/reset"):
        sf = os.path.join(ADIR, ".claude_session_id")
        if os.path.exists(sf):
            os.remove(sf)
            return "Session reset. Next message starts fresh."
        return "No active session to reset."
    if low.startswith("/ps"): return sh(r"ps -eo etime,args | grep -E 'audit\.py|tg_listener' | grep -v grep | head -20")
    if low.startswith("/export"):
        dump = audit_cmd("export 2>&1 | tail -100")
        df = f"{ADIR}/audit_dump.txt"
        if os.path.isfile(df):
            send_doc(df, "audit dump export")
            return "export sent as document"
        return dump or "(export produced no output)"
    # free-form → Claude Code CLI
    return claude(t)


MIN_EDIT_INTERVAL = float(os.environ.get("TG_EDIT_INTERVAL", "1.8"))

def send_get_id(text):
    r = api("sendMessage", chat_id=CHAT, text=(text or "...")[:4000])
    try:
        return r["result"]["message_id"]
    except Exception:
        return None

def edit_msg(mid, text):
    text = (text or "...")[:4000]
    if mid is None:
        send(text); return
    api("editMessageText", chat_id=CHAT, message_id=mid, text=text)

def chat_action(action="typing"):
    try:
        api("sendChatAction", timeout=10, chat_id=CHAT, action=action)
    except Exception:
        pass

def _footer(data):
    usage = data.get("usage", {}); mu = data.get("modelUsage", {})
    dur = data.get("duration_ms", 0); api_dur = data.get("duration_api_ms", 0)
    cost = data.get("total_cost_usd", 0); turns = data.get("num_turns", 1)
    cache = usage.get("cache_read_input_tokens", 0)
    inp = usage.get("input_tokens", 0); out = usage.get("output_tokens", 0)
    models = []
    for name, m in sorted(mu.items()):
        short = name.replace("deepseek-", "").replace("claude-", "")
        models.append(f"{short}: {m['inputTokens']:,}->{m['outputTokens']:,}")
    f = f"\n\n---\nTokens: {inp:,} in / {out:,} out"
    if cache > 0:
        f += f" | Cache: {cache:,}"
    f += f"\nTime: {dur/1000:.1f}s wall / {api_dur/1000:.1f}s api | Cost: ${cost:.4f} | Turns: {turns}"
    if models:
        f += "\n" + " | ".join(models)
    return f

def claude_stream(instruction, reset=False):
    """Streaming Claude over Telegram: live-edit one message as output arrives.
    Full depth preserved (effort max, v4-pro) — streaming only kills the dead-wait feel."""
    import uuid
    env = dict(os.environ); env["IS_SANDBOX"] = "1"
    session_file = os.path.join(ADIR, ".claude_session_id")
    base = ["--dangerously-skip-permissions", "--effort", "max",
            "--append-system-prompt", "你必须始终只用简体中文回复，无论用户用什么语言提问，包括所有解释、总结、状态说明、思考过程和工具调用的描述都用中文，不要用英文输出正文（专有名词/代码/命令除外）。",
            "--output-format", "stream-json", "--verbose", "--include-partial-messages"]
    ctx = ("\n\n(context: you are the audit ops assistant on the fintech audit VPS, "
           "cwd=/home/audit/audit-scripts. Tools: Read/Grep/Bash/Write. Main tool: audit.py "
           "(FOFA recon, AD brute force, Ventureprise PII extraction, SOAP/WCF service "
           "exploitation, SQLite reports). Config: config.sh. DB: results.db. Logs: logs/. "
           "Respond in Chinese, concise. For long-running tasks use nohup background and explain.)")

    resume_id = None
    if not reset and os.path.exists(session_file):
        try:
            with open(session_file) as f:
                resume_id = f.read().strip() or None
        except OSError:
            resume_id = None

    def build(resume):
        if resume:
            return ["claude", "--resume", resume] + base + ["-p", instruction.strip()], None
        nid = str(uuid.uuid4())
        return ["claude", "--session-id", nid] + base + ["-p", instruction.strip() + ctx], nid

    mid = send_get_id("\U0001f914 thinking...")
    state = {"edit": 0.0, "txt": "", "typing": 0.0}

    def tick(transcript, force=False):
        now = time.time()
        if now - state["typing"] >= 4:
            chat_action("typing"); state["typing"] = now
        if mid is None:
            return
        if not force and now - state["edit"] < MIN_EDIT_INTERVAL:
            return
        body = transcript[-3500:].strip() or "\U0001f914 thinking..."
        view = body if force else body + " ▌"
        if view == state["txt"]:
            return
        edit_msg(mid, view)
        state["txt"] = view; state["edit"] = now

    def stream(cmd):
        proc = subprocess.Popen(cmd, cwd=ADIR, env=env, stdout=subprocess.PIPE,
                                stderr=subprocess.STDOUT, text=True, bufsize=1)
        transcript = ""; result_data = None; raw_tail = ""
        start = time.time()
        try:
            for line in proc.stdout:
                if time.time() - start > CLAUDE_TIMEOUT:
                    proc.kill(); transcript += "\n(timeout)"; break
                line = line.strip()
                if not line:
                    continue
                raw_tail = (raw_tail + line + "\n")[-2000:]
                try:
                    ev = json.loads(line)
                except json.JSONDecodeError:
                    continue
                et = ev.get("type")
                if et == "stream_event":
                    e = ev.get("event", {}); ett = e.get("type")
                    if ett == "content_block_delta":
                        d = e.get("delta", {})
                        if d.get("type") == "text_delta":
                            transcript += d.get("text", ""); tick(transcript)
                        elif d.get("type") == "thinking_delta":
                            transcript += d.get("thinking", ""); tick(transcript)
                    elif ett == "content_block_start":
                        cb = e.get("content_block", {})
                        if cb.get("type") == "tool_use":
                            transcript += "\n\U0001f527 " + str(cb.get("name", "tool")) + " ...\n"
                            tick(transcript, force=True)
                elif et == "assistant":
                    for blk in ev.get("message", {}).get("content", []):
                        if blk.get("type") == "tool_use":
                            transcript += "\n\U0001f527 " + str(blk.get("name", "tool")) + " ...\n"
                    tick(transcript, force=True)
                elif et == "result":
                    result_data = ev
        finally:
            try:
                proc.stdout.close()
            except Exception:
                pass
            try:
                proc.wait(timeout=10)
            except Exception:
                pass
        return result_data, raw_tail, transcript

    cmd, new_id = build(resume_id)
    data, raw_tail, transcript = stream(cmd)

    if resume_id and (data is None or data.get("is_error")) and \
       ("no conversation found" in raw_tail.lower() or "not found" in raw_tail.lower()):
        try:
            os.remove(session_file)
        except OSError:
            pass
        cmd, new_id = build(None)
        data, raw_tail, transcript = stream(cmd)

    if data is None:
        edit_msg(mid, transcript[-3500:] or raw_tail[-1500:] or "(claude no output)")
        return
    if data.get("is_error"):
        edit_msg(mid, "Claude error: " + str(data.get("result", "unknown"))[:1500])
        return

    sid = data.get("session_id") or new_id or resume_id
    if sid:
        try:
            with open(session_file, "w") as f:
                f.write(sid)
        except OSError:
            pass

    result = data.get("result") or transcript or "(no output)"
    full = result + _footer(data)
    edit_msg(mid, full[:4000])
    if len(full) > 4000:
        for j in range(4000, len(full), 3800):
            send(full[j:j+3800])

def main():
    if not TOKEN or not CHAT:
        print("missing AUDIT_TG_BOT_TOKEN / AUDIT_TG_CHAT_ID", file=sys.stderr); sys.exit(1)
    send("@scangod_bot audit listener online (streaming). /help for commands.")
    offset = 0
    while True:
        u = api("getUpdates", offset=offset, timeout=60)
        if not u.get("ok"):
            time.sleep(5); continue
        for upd in u.get("result", []):
            offset = upd["update_id"] + 1
            msg = upd.get("message") or upd.get("edited_message") or {}
            if str(msg.get("chat", {}).get("id")) != CHAT:
                continue
            text = msg.get("text", "")
            if not text:
                continue
            if text.startswith("/"):
                heavy = text.split()[0].lower() in ("/fofa", "/brute", "/vp", "/export")
                if heavy:
                    send("⏳ 处理中...")
                try:
                    send(handle(text))
                except Exception as e:
                    send(f"error: {e}")
            else:
                try:
                    claude_stream(text)
                except Exception as e:
                    send(f"error: {e}")

if __name__ == "__main__":
    main()
