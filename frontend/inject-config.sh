#!/bin/sh
set -e
API_BASE="${API_BASE:-http://localhost:8000}"
sed "s|__API_BASE__|${API_BASE}|g" /usr/share/nginx/html/config.js.template > /usr/share/nginx/html/config.js

# The page may only talk to the API. Its address goes into the
# Content-Security-Policy, once for requests and once for log streams
# (the same host over ws/wss).
API_ORIGIN=$(printf '%s' "$API_BASE" | sed -E 's|^(https?://[^/]+).*|\1|')
WS_ORIGIN=$(printf '%s' "$API_ORIGIN" | sed -E 's|^http|ws|')
sed -i "s|__CSP_CONNECT__|${API_ORIGIN} ${WS_ORIGIN}|g" /etc/nginx/security-headers.conf
