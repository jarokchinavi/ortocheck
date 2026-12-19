#!/bin/bash

APP_WORKERS=${APP_WORKERS:-1}
CONFIG_FILE=${CONFIG_FILE:-./config/scanners.yml}
# Only a proxy at these addresses may say who the client is (X-Forwarded-For). Never "*":
# then anyone could make up their address and skip the wait after wrong logins.
FORWARDED_ALLOW_IPS=${FORWARDED_ALLOW_IPS:-127.0.0.1}

# Keep every data file (logbook, keys, stores) in one folder that can be a volume.
if [ -n "${ORTO_DATA_DIR:-}" ]; then
  mkdir -p "$ORTO_DATA_DIR"
  CONFIG_FILE="$(cd "$(dirname "$CONFIG_FILE")" && pwd)/$(basename "$CONFIG_FILE")"
  export CONFIG_FILE
  cd "$ORTO_DATA_DIR"
fi

# Uvicorn with workers
uvicorn app.app:create_app --host=0.0.0.0 --port=8000 --workers="$APP_WORKERS" --forwarded-allow-ips="$FORWARDED_ALLOW_IPS" --proxy-headers --timeout-keep-alive="2"
