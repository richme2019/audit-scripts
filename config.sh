#!/bin/bash
# audit-scripts/config.sh
# 部署时修改这里的配置

# === FOFA ===
FOFA_KEYS=("cha0ns3ffi98txp4uygg6x4ymxltf9rd" "jx4j18r40onbm9tcjdms0wutkcp9qlhz")
FOFA_KEY="${FOFA_KEYS[$RANDOM % ${#FOFA_KEYS[@]}]}"
FOFA_API="https://fofoapi.com/api/v1/search/all"

# === 代理（FOFA 直连，服务探测走代理） ===
PROXY="http://127.0.0.1:12334"
FOFA_PROXY=""  # FOFA 直连，不走代理

# === 已知目标 ===
HK_STAFF_SVC="https://103.26.123.237:443/Service1.asmx"
VENTUREPRISE_SVC="http://ws-wp.ventureprise.cloud:80/Service1.asmx"

# === 数据库 ===
DB_PATH="$HOME/audit-scripts/results.db"

# === 日志 ===
LOG_DIR="$HOME/audit-scripts/logs"
LOG_LEVEL="INFO"  # DEBUG|INFO|WARN|ERROR

# === 限速 ===
PROBE_DELAY="0.5"        # 探测间隔（秒）
BRUTE_DELAY="0.2"        # 爆破请求间隔
FOFA_PAGE_SIZE="50"      # FOFA 每页条数

# === 通知（可选） ===
# TELEGRAM_BOT_TOKEN=""
# TELEGRAM_CHAT_ID=""
