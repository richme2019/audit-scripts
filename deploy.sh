#!/bin/bash
# ============================================================
# audit-scripts 一键部署脚本
# 用法: bash deploy.sh [VPS_IP]
# ============================================================
set -e

VPS_IP="${1:-}"
REMOTE_USER="root"
REMOTE_DIR="/home/audit"
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"

RED='\033[0;31m'; GREEN='\033[0;32m'; YELLOW='\033[1;33m'; NC='\033[0m'
info()  { echo -e "${GREEN}[+]${NC} $1"; }
warn()  { echo -e "${YELLOW}[!]${NC} $1"; }
error() { echo -e "${RED}[X]${NC} $1"; }

# ============================================================
# Step 0: Check environment
# ============================================================
echo "========================================"
echo " audit-scripts One-Click Deploy"
echo "========================================"
echo ""

if [ -z "$VPS_IP" ]; then
    read -p "VPS IP address: " VPS_IP
fi

# Test SSH connectivity
if ! ssh -o ConnectTimeout=5 -o StrictHostKeyChecking=no ${REMOTE_USER}@${VPS_IP} "echo ok" &>/dev/null; then
    error "Cannot SSH to ${REMOTE_USER}@${VPS_IP}"
    exit 1
fi
info "SSH connection OK"

# ============================================================
# Step 1: System setup
# ============================================================
info "Step 1: System dependencies..."
ssh ${REMOTE_USER}@${VPS_IP} "bash -s" << 'SYS_SETUP'
set -e
apt-get update -qq
apt-get install -y -qq python3 python3-pip curl unzip sqlite3 rclone jq > /dev/null 2>&1
echo "  Packages installed"

# Create audit user if not exists
if ! id -u audit &>/dev/null; then
    useradd -m -s /bin/bash audit
    echo "  User 'audit' created"
fi
SYS_SETUP

# ============================================================
# Step 2: Upload project files
# ============================================================
info "Step 2: Uploading project files..."
ssh ${REMOTE_USER}@${VPS_IP} "mkdir -p ${REMOTE_DIR}/audit-scripts/logs"

# Upload all scripts
if [ -f "${SCRIPT_DIR}/audit.py" ]; then
    scp -q ${SCRIPT_DIR}/audit.py ${SCRIPT_DIR}/config.sh ${SCRIPT_DIR}/*.py \
        ${REMOTE_USER}@${VPS_IP}:${REMOTE_DIR}/audit-scripts/ 2>/dev/null || true
fi

# Upload environment file
cat > /tmp/.audit_bot.env << ENVEOF
AUDIT_TG_BOT_TOKEN=8135655177:AAG-V8nbkikXVmJDwSoFbhF2OtQRJq5kD00
AUDIT_TG_CHAT_ID=8889247535
AUDIT_DIR=${REMOTE_DIR}/audit-scripts
AUDIT_DB=${REMOTE_DIR}/audit-scripts/results.db
PROBE_DELAY=0.3
PROBE_TIMEOUT=10
HOME=${REMOTE_DIR}
ENVEOF
scp -q /tmp/.audit_bot.env ${REMOTE_USER}@${VPS_IP}:${REMOTE_DIR}/audit-scripts/

# Upload Claude Code API key env
cat > /tmp/.claude-code-systemd.env << ENVEOF
ANTHROPIC_API_KEY=sk-ant-api03-xxx
ENVEOF
scp -q /tmp/.claude-code-systemd.env ${REMOTE_USER}@${VPS_IP}:${REMOTE_DIR}/.config/ 2>/dev/null || true

info "Files uploaded"

# ============================================================
# Step 3: Claude Code setup
# ============================================================
info "Step 3: Claude Code CLI..."
ssh ${REMOTE_USER}@${VPS_IP} "bash -s" << 'CLAUDE_SETUP'
# Check if Claude CLI is installed
if ! command -v claude &>/dev/null; then
    echo "  Installing Claude Code CLI..."
    npm install -g @anthropic-ai/claude-code@latest 2>/dev/null || \
        echo "  WARNING: Claude CLI install failed (may need manual npm setup)"
else
    echo "  Claude CLI already installed: $(claude --version 2>/dev/null || echo 'ok')"
fi

# Setup Claude settings for audit user
AUDIT_HOME=/home/audit
mkdir -p ${AUDIT_HOME}/.claude

cat > ${AUDIT_HOME}/.claude/settings.json << 'EOF'
{
  "permissions": {
    "allow": ["Bash", "Read", "Write", "Edit", "Glob", "Grep", "WebSearch", "WebFetch", "Task", "Agent"],
    "defaultMode": "acceptEdits"
  }
}
EOF

chown -R audit:audit ${AUDIT_HOME}/.claude
echo "  Claude Code settings configured"
CLAUDE_SETUP

# ============================================================
# Step 4: systemd service
# ============================================================
info "Step 4: systemd service..."
ssh ${REMOTE_USER}@${VPS_IP} "bash -s" << 'SERVICE_SETUP'
cat > /etc/systemd/system/tg-audit-listener.service << 'UNITEOF'
[Unit]
Description=Telegram Audit Bot Listener (@scangod_bot)
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=audit
WorkingDirectory=/home/audit/audit-scripts
EnvironmentFile=/home/audit/audit-scripts/.audit_bot.env
EnvironmentFile=/home/audit/.config/claude-code-systemd.env
Environment=HOME=/home/audit
Environment=IS_SANDBOX=1
ExecStart=/usr/bin/python3 -u /home/audit/audit-scripts/tg_listener.py
Restart=always
RestartSec=10

[Install]
WantedBy=multi-user.target
UNITEOF

systemctl daemon-reload
systemctl enable tg-audit-listener
systemctl restart tg-audit-listener
echo "  systemd service installed and started"
SERVICE_SETUP

# ============================================================
# Step 5: rclone Google Drive (token must be provided)
# ============================================================
info "Step 5: rclone Google Drive..."
warn "rclone installed but needs manual OAuth token. Run: rclone config"

# Check if rclone config exists
ssh ${REMOTE_USER}@${VPS_IP} "sudo -u audit rclone listremotes 2>/dev/null | grep gdrive" && \
    info "Google Drive remote configured" || \
    warn "Google Drive NOT configured. Run 'rclone config' manually on VPS"

# ============================================================
# Step 6: Verify deployment
# ============================================================
info "Step 6: Verify..."
ssh ${REMOTE_USER}@${VPS_IP} "bash -s" << 'VERIFY'
echo "  Systemd: $(systemctl is-active tg-audit-listener 2>/dev/null || echo 'NOT RUNNING')"
echo "  Python: $(python3 --version 2>/dev/null || echo 'NOT FOUND')"
echo "  rclone: $(rclone version 2>/dev/null | head -1 || echo 'NOT FOUND')"
echo "  SQLite: $(sqlite3 --version 2>/dev/null || echo 'NOT FOUND')"
echo "  Claude: $(which claude 2>/dev/null || echo 'NOT FOUND')"
echo "  Disk: $(df -h /home/audit | tail -1 | awk '{print $4}') free"
echo "  Files: $(find /home/audit/audit-scripts -type f | wc -l) in audit-scripts"
VERIFY

# ============================================================
# Step 7: Telegram notification
# ============================================================
info "Step 7: Test notification..."
ssh ${REMOTE_USER}@${VPS_IP} "bash -s" << 'NOTIFY'
python3 -c "
import urllib.request, urllib.parse
token='8135655177:AAG-V8nbkikXVmJDwSoFbhF2OtQRJq5kD00'
chat='8889247535'
msg='Deploy complete: ' + '$(hostname)' + ' @ ' + '$(curl -s ifconfig.me)'
data = urllib.parse.urlencode({'chat_id': chat, 'text': msg}).encode()
urllib.request.urlopen(f'https://api.telegram.org/bot{token}/sendMessage', data=data, timeout=5)
print('  Telegram notification sent')
" 2>/dev/null || echo "  Telegram notification skipped"
NOTIFY

echo ""
echo "========================================"
echo " DEPLOY COMPLETE"
echo "========================================"
echo ""
echo "VPS: ${REMOTE_USER}@${VPS_IP}"
echo "Directory: ${REMOTE_DIR}/audit-scripts/"
echo ""
echo "Quick commands:"
echo "  ssh ${REMOTE_USER}@${VPS_IP}"
echo "  ssh ${REMOTE_USER}@${VPS_IP} 'systemctl status tg-audit-listener'"
echo "  ssh ${REMOTE_USER}@${VPS_IP} 'sudo -u audit rclone config'  # setup GDrive sync"
echo ""
