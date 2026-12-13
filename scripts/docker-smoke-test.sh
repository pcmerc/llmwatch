#!/usr/bin/env bash
# Smoke-test a built llmwatch image the way the README tells people to run it:
# read-only root, no capabilities, no-new-privileges, config mounted read-only.
#   usage: scripts/docker-smoke-test.sh IMAGE [slim|full]
set -euo pipefail
IMAGE=${1:?usage: $0 IMAGE [slim|full]}
VARIANT=${2:-slim}
NAME=llmwatch-smoke-$$
PORT=${SMOKE_PORT:-18765}
WORK=$(mktemp -d)
cleanup() { docker rm -f "$NAME" >/dev/null 2>&1 || true; docker volume rm -f "$NAME" >/dev/null 2>&1 || true; rm -rf "$WORK"; }
trap cleanup EXIT
fail() { echo "FAIL: $*" >&2; docker logs "$NAME" 2>&1 | tail -20 >&2 || true; exit 1; }
HARDEN=(--read-only --tmpfs /tmp --cap-drop ALL --security-opt no-new-privileges)

echo "1. refuses to serve without a token"
out=$(docker run --rm "${HARDEN[@]}" "$IMAGE" 2>&1 || true)
grep -q "needs at least one token" <<<"$out" || fail "started without a token: $out"

TOKEN=$(python3 -c 'import secrets; print("lw_" + secrets.token_urlsafe(32))')
HASH=$(python3 -c 'import hashlib, sys; print("sha256:" + hashlib.sha256(sys.argv[1].encode()).hexdigest())' "$TOKEN")
printf '{"server":{"tokens":[{"name":"smoke","role":"admin","token":"%s"}]}}' "$HASH" > "$WORK/config.json"
chmod 644 "$WORK/config.json"   # throwaway config holding only a hash; real configs: chown 10001, chmod 600

docker run -d --name "$NAME" "${HARDEN[@]}" -p "127.0.0.1:$PORT:8765" \
  -v "$NAME:/data" -v "$WORK/config.json:/config/config.json:ro" "$IMAGE" >/dev/null

echo "2. becomes healthy"
for _ in $(seq 1 60); do
  state=$(docker inspect -f '{{.State.Health.Status}}' "$NAME")
  [ "$state" = healthy ] && break
  [ "$(docker inspect -f '{{.State.Running}}' "$NAME")" = true ] || fail "container exited"
  sleep 1
done
[ "$state" = healthy ] || fail "health: $state"

echo "3. runs as the unprivileged user"
[ "$(docker exec "$NAME" id -u)" = 10001 ] || fail "not uid 10001"

echo "4. rejects requests without a token, serves with one"
code=$(curl -s --noproxy '*' -o /dev/null -w '%{http_code}' -X POST "http://127.0.0.1:$PORT/mcp" -d '{}')
[ "$code" = 401 ] || fail "/mcp without token gave $code"
curl -sf --noproxy '*' -X POST "http://127.0.0.1:$PORT/mcp" -H "Authorization: Bearer $TOKEN" \
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/list"}' | grep -q '"scan_message"' || fail "tools/list"

echo "5. image filesystem is read-only; state lands on /data"
docker exec "$NAME" sh -c 'touch /opt/llmwatch/x' 2>/dev/null && fail "image filesystem writable"
docker exec "$NAME" test -f /data/llmwatch.db || fail "no state in /data"
docker exec "$NAME" test -f /data/self-baseline.json || fail "no self-integrity baseline"

echo "6. doctor runs"
docker exec "$NAME" llmwatch doctor > "$WORK/doctor.txt" 2>&1 || true
grep -q "self integrity" "$WORK/doctor.txt" || { cat "$WORK/doctor.txt"; fail "doctor"; }

if [ "$VARIANT" = full ]; then
  echo "7. full extras present"
  docker exec "$NAME" tesseract --version >/dev/null 2>&1 || fail "tesseract missing"
  docker exec "$NAME" python -c "import PIL, pymysql, yaml" || fail "python extras missing"
  grep -E "^ *ok +ocr" "$WORK/doctor.txt" >/dev/null || { cat "$WORK/doctor.txt"; fail "doctor ocr not ok"; }
fi
echo "OK: $IMAGE ($VARIANT)"
