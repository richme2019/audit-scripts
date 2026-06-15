#!/bin/bash
# 一键安装到任意 VPS (Debian/Ubuntu)
set -e

REMOTE_DIR="/root/audit-scripts"

echo "=== audit-scripts installer ==="

# 依赖
apt-get update -qq
apt-get install -y -qq python3 curl sqlite3

# 初始化
mkdir -p "$REMOTE_DIR/logs"
cd "$REMOTE_DIR"

# 如果还没有 audit.py，创建符号链接
if [ ! -f "audit.py" ]; then
    echo "Please upload audit.py first:"
    echo "  scp audit.py config.sh root@<vps>:$REMOTE_DIR/"
    exit 1
fi

# 初始化数据库
python3 audit.py stats

# 安装 crontab（每 6 小时）
python3 audit.py cron --install

echo ""
echo "=== Installed ==="
echo "  python3 $REMOTE_DIR/audit.py --help"
echo "  python3 $REMOTE_DIR/audit.py report"
echo "  python3 $REMOTE_DIR/audit.py fofa --region HK --probe"
echo "  python3 $REMOTE_DIR/audit.py ventureprise --ref-start WS850000 --ref-end WS850100"
