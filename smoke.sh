#!/bin/sh
set -eu
if [ -z "${BLOCK_PAGE:-}" ] && [ -f .env ]; then
  BLOCK_PAGE=$(sed -n "s/^BLOCK_PAGE=//p" .env)
fi
if [ -z "${BLOCK_TARGETS+x}" ] && [ -f .env ]; then
  BLOCK_TARGETS=$(sed -n "s/^BLOCK_TARGETS=//p" .env)
fi
frames=20
if [ -n "${BLOCK_TARGETS:-}" ]; then
  frames=$(printf '%s\n' "$BLOCK_TARGETS" | awk -F, '{print NF}')
fi
base=http://127.0.0.1:${PORT:-8080}
expected=${EXPECTED_ORIGIN:-origin reached}
body=$(curl -fsS --retry 5 --retry-all-errors --retry-delay 1 "$base/")
[ "$body" = "$expected" ] || { echo "Unexpected origin response" >&2; exit 1; }

check_block() {
  response=$(curl -sS -w '\n%{http_code}' "$@")
  [ "$(printf '%s\n' "$response" | tail -1)" = 403 ]
  if [ "${BLOCK_PAGE:-default}" = fobidden ]; then
    [ "$(printf '%s\n' "$response" | grep -c '<iframe .*src="https://')" = "$frames" ]
  else
    printf '%s\n' "$response" | grep -q '<h1>Request blocked</h1>'
    printf '%s\n' "$response" | grep -q '<svg '
    case "$response" in *'<iframe'*) exit 1;; esac
  fi
}
check_block "$base/fobidden"
check_block -X POST "$base/demo/private"
check_block -H 'X-Waf-Test: block' "$base/"
[ "$(curl -fsS "$base/demo/private")" = "$expected" ]
echo "PASS: origin, regex, method, header and ${BLOCK_PAGE:-default} block page"
