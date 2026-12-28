#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
BIN="${BIN:-./target/release/nettools-server}"
if [ ! -x "$BIN" ]; then
  echo "Сначала соберите сервер: cargo build --release"
  exit 1
fi
PORT="${TEST_PORT:-18080}"
LOG="$(mktemp)"
PORT="$PORT" "$BIN" >"$LOG" 2>&1 &
PID=$!
trap 'kill "$PID" 2>/dev/null || true; rm -f "$LOG"' EXIT
BASE="http://127.0.0.1:$PORT"
UP=0
for _ in $(seq 1 60); do
  if curl -sf -m 1 "$BASE/health" >/dev/null 2>&1; then UP=1; break; fi
  sleep 0.1
done
if [ "$UP" != "1" ]; then echo "Сервер не запустился:"; cat "$LOG"; exit 1; fi

PASS=0; FAIL=0
ok() { echo "  ok   $1"; PASS=$((PASS + 1)); }
bad() { echo "  FAIL $1"; FAIL=$((FAIL + 1)); }
expect_eq() { if [ "$2" = "$3" ]; then ok "$1"; else bad "$1 (ожидалось '$3', получено '$2')"; fi; }
expect_contains() { if printf '%s' "$2" | grep -q -- "$3"; then ok "$1"; else bad "$1 (нет '$3' в ответе)"; fi; }

echo "== статика и ассеты"
expect_eq "GET /health" "$(curl -s -m 3 "$BASE/health")" '{"ok":true}'
for f in / /index.html /styles.css /app.js /diag.js /sound.js /cap.js /capui.js /net.js /integrations.js /sw.js /manifest.webmanifest /icons/icon.svg /icons/icon-192.png; do
  code="$(curl -s -m 3 -o /dev/null -w '%{http_code}' "$BASE$f")"
  expect_eq "GET $f" "$code" "200"
done
HDR="$(curl -s -m 3 -D - -o /dev/null -H 'Accept-Encoding: gzip' "$BASE/")"
expect_contains "gzip для index.html" "$HDR" "content-encoding: gzip"
expect_contains "ETag для index.html" "$HDR" "etag:"
ETAG="$(printf '%s' "$HDR" | tr -d '\r' | awk -F': ' 'tolower($1)=="etag"{print $2}')"
expect_eq "304 по If-None-Match" "$(curl -s -m 3 -o /dev/null -w '%{http_code}' -H "If-None-Match: $ETAG" "$BASE/")" "304"
expect_eq "404 для несуществующего файла" "$(curl -s -m 3 -o /dev/null -w '%{http_code}' "$BASE/nope.bin")" "404"
expect_eq "POST на статику -> 405" "$(curl -s -m 3 -o /dev/null -w '%{http_code}' -X POST "$BASE/")" "405"

echo "== синтаксис JS"
if command -v node >/dev/null 2>&1; then
  JS_OK=1
  for f in web/*.js; do node --check "$f" >/dev/null 2>&1 || { JS_OK=0; bad "node --check $f"; }; done
  [ "$JS_OK" = "1" ] && ok "node --check web/*.js"
  if [ -f scripts/test-cap.js ]; then
    if node scripts/test-cap.js >/dev/null 2>&1; then ok "pcap-экспорт (scripts/test-cap.js)"; else bad "pcap-экспорт (scripts/test-cap.js)"; fi
  fi
else
  echo "  skip node не установлен"
fi

echo "== прокси"
expect_contains "чужой домен запрещён" "$(curl -s -m 5 "$BASE/proxy?url=https%3A%2F%2Fexample.com%2F")" '"error":"host_not_allowed"'
expect_contains "невалидный url" "$(curl -s -m 5 "$BASE/proxy?url=not-a-url")" '"error":"bad_url"'
NODES="$(curl -s -m 15 "$BASE/proxy?url=https%3A%2F%2Fcheck-host.net%2Fnodes%2Fhosts" || true)"
expect_contains "GET /proxy check-host.net" "$NODES" '"nodes"'
SITE="$(curl -s -m 20 -X POST -H 'Content-Type: application/json' -d '{"host":"example.com"}' "$BASE/proxy?url=https%3A%2F%2Fspeedtest-ru.ru%2Fbackend%2Fsite" || true)"
expect_contains "POST /proxy speedtest-ru.ru" "$SITE" '"display"'

echo "== /resolve и /scan"
expect_contains "DNS-резолв example.com" "$(curl -s -m 10 "$BASE/resolve?host=example.com")" '"ips"'
expect_contains "/resolve без host" "$(curl -s -m 5 "$BASE/resolve")" '"error":"bad_host"'
SCAN="$(curl -s -m 20 -X POST -H 'Content-Type: application/json' -d "{\"host\":\"127.0.0.1\",\"ports\":[1,2,$PORT]}" "$BASE/scan")"
expect_contains "скан находит открытый порт сервера" "$SCAN" '"open":1'
expect_contains "скан определяет HTTP-баннер" "$SCAN" 'HTTP/1.0 200 OK'
expect_contains "скан: закрытый порт" "$SCAN" '"state":"closed"'
expect_contains "скан: некорректный хост" "$(curl -s -m 5 -X POST -d '{"host":"bad host!","ports":[80]}' "$BASE/scan")" '"error":"bad_host"'
expect_contains "скан: пустой список портов" "$(curl -s -m 5 -X POST -d '{"host":"127.0.0.1","ports":[]}' "$BASE/scan")" '"error":"bad_ports"'
expect_contains "скан: порты вне диапазона игнорируются" "$(curl -s -m 5 -X POST -d '{"host":"127.0.0.1","ports":[0,70000]}' "$BASE/scan")" '"error":"bad_ports"'
expect_eq "скан: GET -> 405" "$(curl -s -m 5 -o /dev/null -w '%{http_code}' "$BASE/scan")" "405"
expect_eq "скан: чужой Origin -> 403" "$(curl -s -m 5 -o /dev/null -w '%{http_code}' -X POST -H 'Origin: https://evil.example' -d '{"host":"127.0.0.1","ports":[80]}' "$BASE/scan")" "403"
expect_eq "/proxy без url -> 200 json" "$(curl -s -m 5 -o /dev/null -w '%{http_code}' "$BASE/proxy")" "200"

echo
echo "Итого: $PASS пройдено, $FAIL провалено"
[ "$FAIL" = "0" ]
