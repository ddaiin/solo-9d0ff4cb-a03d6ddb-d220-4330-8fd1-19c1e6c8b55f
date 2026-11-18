#!/usr/bin/env bash
# 无 Docker 环境下的本地启动脚本（自测/演示用）。
# 生产部署请使用 docker compose up --build。
#
# 启用双向 TLS 演示：  MTLS_ENABLED=1 ./run_local.sh
set -euo pipefail

cd "$(dirname "$0")"
DATA_DIR="$(pwd)/data/certs"
export CERT_DATA_DIR="$DATA_DIR"
export CERT_POLL_INTERVAL="${CERT_POLL_INTERVAL:-0.5}"
export MTLS_ENABLED="${MTLS_ENABLED:-0}"
mkdir -p "$DATA_DIR"

cleanup() {
  kill "${MGMT_PID:-}" "${TLS_PID:-}" 2>/dev/null || true
}
trap cleanup EXIT INT TERM

python -m uvicorn app.main:app --host 127.0.0.1 --port 8000 &
MGMT_PID=$!
python -m app.tls_service &
TLS_PID=$!

echo "管理接口:  http://127.0.0.1:8000/docs"
echo "HTTPS 服务: https://127.0.0.1:8443/  (curl -k)"
if [ "$MTLS_ENABLED" = "1" ]; then
  DEMO="$DATA_DIR/mtls-demo"
  echo "mTLS 已启用。演示客户端证书（首次启动自动生成）："
  echo "  CA:      $DEMO/demo-ca/ca.pem"
  echo "  客户端:  $DEMO/clients/collector-01.pem / .key 等"
  echo "  示例:    curl -k \\   # -k：演示服务器证书是自签的"
  echo "             --cert $DEMO/clients/collector-01.pem \\"
  echo "             --key  $DEMO/clients/collector-01.key \\"
  echo "             https://127.0.0.1:8443/health"
  echo "  吊销:    在 /docs 的 POST /certificates/revoke 输入序列号"
  echo "           （序列号见 GET /demo-pki/clients 或 /mtls/status）"
fi
wait
