#!/usr/bin/env bash
# Orto installer: installs and starts Orto from this folder on Linux or macOS.
# No download from the internet except the usual pip packages, no sudo, no outside account.
#
#   ./install.sh            venv in ./.orto-venv, then start Orto
#   ./install.sh --docker   use docker compose instead of a venv
#   ./install.sh --dry-run  show what would happen, change nothing
#   ./install.sh --config-only  only write the starter config and token, do not install
#   ./install.sh --with-checks  also install the message checks (prompt injection, toxicity,
#                               ...): AI model software, a big download (torch)
# Without --with-checks only the Guard, dashboard and API are installed (small, quick).
# Options: --port N (default 8000)   Run it again any time: it never overwrites your
# config or keys.
set -euo pipefail

SRC="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
HOME_DIR="${ORTO_INSTALL_DIR:-$SRC}"
VENV="$HOME_DIR/.orto-venv"
DATA="$HOME_DIR/orto-data"
ENV_FILE="$DATA/orto.env"
CONFIG="$DATA/scanners.yml"
LOG="$DATA/orto.log"
PIDFILE="$DATA/orto.pid"
PORT=8000
MODE=venv
DRY=0
CONFIG_ONLY=0
WITH_CHECKS=0

say() { printf '%s\n' "$*"; }
die() { printf 'Error: %s\n' "$*" >&2; exit 1; }

while [ $# -gt 0 ]; do
  case "$1" in
    --docker) MODE=docker ;;
    --dry-run) DRY=1 ;;
    --config-only) CONFIG_ONLY=1 ;;
    --with-checks) WITH_CHECKS=1 ;;
    --port)
      shift
      [ $# -gt 0 ] || die "--port needs a number"
      PORT="$1" ;;
    -h|--help) sed -n '2,13p' "${BASH_SOURCE[0]}"; exit 0 ;;
    *) die "unknown option: $1 (try --help)" ;;
  esac
  shift
done
case "$PORT" in ''|*[!0-9]*) die "--port must be a number" ;; esac
[ "${#PORT}" -le 5 ] && [ "$PORT" -ge 1 ] && [ "$PORT" -le 65535 ] || die "--port must be between 1 and 65535"

run() { # run a step, or only say it in --dry-run
  if [ "$DRY" = 1 ]; then say "[dry-run] would run: $*"; else "$@"; fi
}

if [ "$WITH_CHECKS" = 1 ]; then
  say "Extra software: will be installed (a big download)."
fi

# ---- 1. checks -------------------------------------------------------------
[ -f "$SRC/pyproject.toml" ] && [ -f "$SRC/orto_api/pyproject.toml" ] \
  || die "run this script from an Orto folder (pyproject.toml and orto_api/ not found)"

PY=""
if [ "$MODE" = venv ]; then
  for c in python3 python3.12 python3.11 python3.10; do
    if command -v "$c" >/dev/null 2>&1 \
       && "$c" -c 'import sys; sys.exit(0 if (3,10) <= sys.version_info[:2] < (3,13) else 1)' 2>/dev/null; then
      PY="$c"; break
    fi
  done
  [ -n "$PY" ] || die "Python 3.10, 3.11 or 3.12 is needed. Install it, or run: ./install.sh --docker"
  say "Using $PY ($("$PY" -c 'import sys; print(sys.version.split()[0])'))."
else
  command -v docker >/dev/null 2>&1 || die "docker not found. Install docker, or run ./install.sh without --docker"
  docker compose version >/dev/null 2>&1 || die "'docker compose' not found. Install the docker compose plugin."
fi

# ---- 2. starter config (only if none exists) --------------------------------
run mkdir -p "$DATA"
[ "$DRY" = 1 ] || chmod 700 "$DATA"

if [ -e "$ENV_FILE" ]; then
  say "Keeping your existing $ENV_FILE (admin token not changed)."
elif [ "$DRY" = 1 ]; then
  say "[dry-run] would write $ENV_FILE with a new admin token (mode 0600)."
else
  # Python only generates the random token; the file is created 0600 from the start.
  TOKEN="$(python3 -c 'import secrets; print(secrets.token_urlsafe(32))')"
  ( umask 077; printf 'AUTH_TOKEN=%s\nAUDIT_PATH=%s\n' "$TOKEN" "$DATA/orto_audit.db" > "$ENV_FILE" )
  chmod 600 "$ENV_FILE"
  unset TOKEN
  say "Wrote $ENV_FILE with a new admin token (shown nowhere; open the file to read it)."
fi

if [ -e "$CONFIG" ]; then
  say "Keeping your existing $CONFIG."
elif [ "$DRY" = 1 ]; then
  say "[dry-run] would copy the starter config to $CONFIG (mode 0600)."
else
  ( umask 077; cp "$SRC/orto_api/config/scanners.yml" "$CONFIG" )
  chmod 600 "$CONFIG"
  say "Wrote starter config $CONFIG."
fi

if [ "$CONFIG_ONLY" = 1 ] || [ "$DRY" = 1 ]; then
  if [ "$DRY" = 1 ]; then
    if [ "$MODE" = docker ]; then
      say "[dry-run] would run: docker compose up -d --build (the docker way)"
    else
      say "[dry-run] would run: $PY -m venv $VENV (if it is not there yet)"
      if [ "$WITH_CHECKS" = 1 ]; then
        say "[dry-run] would run: $VENV/bin/python -m pip install ${SRC}[checks] $SRC/orto_api"
      else
        say "[dry-run] would run: $VENV/bin/python -m pip install $SRC $SRC/orto_api"
      fi
      say "[dry-run] would run: $VENV/bin/python -m uvicorn app.app:create_app --factory --host 127.0.0.1 --port $PORT (from $DATA)"
    fi
  fi
  [ "$DRY" = 1 ] && say "Dry run finished. Nothing was installed or started."
  [ "$CONFIG_ONLY" = 1 ] && [ "$DRY" = 0 ] && say "Config written. Nothing was installed or started."
  exit 0
fi

# ---- 3a. docker path --------------------------------------------------------
if [ "$MODE" = docker ]; then
  say "Building and starting with docker compose (the first build takes a few minutes)."
  EXTRAS=""
  [ "$WITH_CHECKS" = 1 ] && EXTRAS="[cpu]"
  ORTO_EXTRAS="$EXTRAS" ORTO_PORT="$PORT" docker compose -f "$SRC/orto_api/docker-compose.yml" \
    --env-file "$ENV_FILE" up -d --build
  LOGCMD="docker compose -f $SRC/orto_api/docker-compose.yml logs orto-api"
else
# ---- 3b. venv path ----------------------------------------------------------
  if [ ! -x "$VENV/bin/python" ]; then
    say "Making the virtual environment $VENV ..."
    "$PY" -m venv "$VENV"
  fi
  WANT='import orto, app'
  [ "$WITH_CHECKS" = 1 ] && WANT='import orto, app, torch, transformers'
  if ! "$VENV/bin/python" -c "$WANT" >/dev/null 2>&1; then
    TARGET="$SRC"
    if [ "$WITH_CHECKS" = 1 ]; then
      say "Installing Orto, the web service and the extra software (a big download) ..."
      TARGET="${SRC}[checks]"
    else
      say "Installing Orto and the web service (quick) ..."
    fi
    "$VENV/bin/python" -m pip install --quiet --upgrade pip
    # pip may print a harmless "setuptools ... package data" warning: show the output only if the install fails.
    if ! PIP_OUT=$("$VENV/bin/python" -m pip install --quiet "$TARGET" "$SRC/orto_api" 2>&1); then
      printf '%s\n' "$PIP_OUT" >&2
      die "The install failed (the pip messages are above)."
    fi
  else
    say "Orto is already installed in $VENV."
  fi

  if [ -f "$PIDFILE" ] && kill -0 "$(cat "$PIDFILE")" 2>/dev/null; then
    say "Orto is already running (process $(cat "$PIDFILE"))."
    if [ "$WITH_CHECKS" = 1 ]; then
      say "Stop Orto first: kill $(cat "$PIDFILE"), then run again, so the checks switch on."
    fi
  else
    say "Starting Orto on 127.0.0.1:$PORT ..."
    (
      cd "$DATA"
      umask 077  # the log holds the one-time setup code: private, like the keys
      set -a
      # shellcheck disable=SC1090
      . "$ENV_FILE"
      set +a
      CONFIG_FILE="$CONFIG" nohup "$VENV/bin/python" -m uvicorn app.app:create_app --factory \
        --host 127.0.0.1 --port "$PORT" > "$LOG" 2>&1 &
      echo $! > "$PIDFILE"
    )
  fi
  LOGCMD="tail -n 20 $LOG"
fi

# ---- 4. wait, then tell the person what to do next ---------------------------
say "Waiting for Orto to answer ..."
up=0
for _ in $(seq 1 120); do
  if python3 -c "import urllib.request,sys; urllib.request.urlopen('http://127.0.0.1:$PORT/healthz', timeout=2)" 2>/dev/null; then
    up=1; break
  fi
  sleep 1
done
[ "$up" = 1 ] || die "Orto did not answer in 2 minutes. Look at the log: $LOGCMD"

say ""
say "Orto is running."
say "  Dashboard:  http://127.0.0.1:$PORT/dashboard   (only this server can reach it)"
say "  First visit: open /dashboard/setup and type the one-time setup code."
say "  Setup code:  printed in the start-up log (it works once, for 24 hours):"
say "               $LOGCMD"
say "  Config:      $CONFIG   Admin token: $ENV_FILE (both private, mode 0600)"
say ""
say "To reach the dashboard from other computers, put a proxy with https in front"
say "(for example Caddy or nginx). Never send the admin token or logins over plain http."
