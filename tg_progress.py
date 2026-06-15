#!/usr/bin/env python3
"""tg_progress.py — 实时进度推送到 Telegram。
被 audit.py 导入，在每个阶段自动发送进度更新。

用法:
  from tg_progress import progress
  progress("FOFA 搜索中", "region=HK, 找到 45 个目标")
  progress("探测完成", "120 存活 / 500 总数", critical=True)
"""

import os, urllib.request, urllib.parse, json, threading
from datetime import datetime

TOKEN = os.environ.get("AUDIT_TG_BOT_TOKEN", "")
CHAT  = os.environ.get("AUDIT_TG_CHAT_ID", "")
ENABLED = bool(TOKEN and CHAT)

_sent_count = 0
_lock = threading.Lock()


def _send_raw(text, silent=True):
    """发送单条消息到 Telegram"""
    global _sent_count
    if not ENABLED:
        return
    with _lock:
        _sent_count += 1
    url = f"https://api.telegram.org/bot{TOKEN}/sendMessage"
    for i in range(0, len(text), 3800):
        chunk = text[i:i+3800]
        data = urllib.parse.urlencode({
            "chat_id": CHAT,
            "text": chunk,
            "disable_notification": silent,
            "parse_mode": "HTML",
        }).encode()
        try:
            urllib.request.urlopen(url, data=data, timeout=10).read()
        except Exception:
            pass  # 静默失败，不影响主流程


def progress(phase, detail="", critical=False):
    """发送进度更新。
    - phase: 阶段名称 (如 "FOFA搜索", "存活探测", "PII抽取")
    - detail: 详细内容
    - critical: True 时发送通知声音
    """
    if not ENABLED:
        return
    ts = datetime.now().strftime("%H:%M:%S")
    icon = "🔔" if critical else "📡"
    msg = f"{icon} <b>[{ts}] {phase}</b>"
    if detail:
        msg += f"\n{detail}"
    _send_raw(msg, silent=not critical)


def hit(finding_type, summary):
    """发送发现通知（PII / 弱密码 / 暴露服务）"""
    if not ENABLED:
        return
    ts = datetime.now().strftime("%H:%M:%S")
    icons = {
        "pii": "🔴", "cred": "🔑", "exposed": "⚠️",
        "wsdl": "📋", "data": "📊", "auth": "🚪",
    }
    icon = icons.get(finding_type, "📌")
    msg = f"{icon} <b>[{ts}] {finding_type.upper()}</b>\n{summary}"
    _send_raw(msg, silent=False)  # 发现类通知带声音


def summary(title, lines):
    """发送阶段总结"""
    if not ENABLED:
        return
    ts = datetime.now().strftime("%H:%M:%S")
    body = "\n".join(f"  • {l}" for l in lines[:15])
    msg = f"📊 <b>[{ts}] {title}</b>\n{body}"
    _send_raw(msg, silent=True)


def stats():
    """返回已发送消息数"""
    return _sent_count


# 自检
if __name__ == "__main__":
    if not ENABLED:
        print("未配置 AUDIT_TG_BOT_TOKEN / AUDIT_TG_CHAT_ID")
    else:
        progress("模块加载", "tg_progress.py 在线", critical=True)
        hit("pii", "测试 PII 发现: 138 条客户记录")
        summary("测试总结", ["FOFA 目标: 500", "存活: 45", "PII 命中: 2"])
        print(f"已发送 {_sent_count} 条消息")
