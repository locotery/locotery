#!/usr/bin/env bash
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$repo_root"

state_dir=.dev
binary=target/debug/locotery-cli
port="${PORT:-5150}"
secret_file="$state_dir/session_secret"
pid_file="$state_dir/server.pid"
log_file="$state_dir/server.log"

mkdir -p "$state_dir"
if [[ ! -s "$secret_file" ]]; then
  openssl rand -base64 64 | tr -d '\n' >"$secret_file"
  chmod 600 "$secret_file"
fi

listeners() {
  lsof -nP -tiTCP:"$port" -sTCP:LISTEN 2>/dev/null || true
}

stop_server() {
  local pid
  for pid in $(listeners); do
    if [[ "$(ps -o comm= -p "$pid")" != *locotery-cli* ]]; then
      echo "port $port is held by pid $pid, which is not locotery-cli; not killing it" >&2
      exit 1
    fi
    kill "$pid"
  done
  for _ in $(seq 50); do
    [[ -z "$(listeners)" ]] && return 0
    sleep 0.2
  done
  echo "locotery-cli did not release port $port" >&2
  exit 1
}

start_server() {
  env -u AWS_ACCESS_KEY_ID -u AWS_SECRET_ACCESS_KEY -u AWS_SESSION_TOKEN -u AWS_CREDENTIAL_EXPIRATION \
    LOCO_ENV="${LOCO_ENV:-development}" \
    BINDING="${BINDING:-localhost}" \
    PORT="$port" \
    AWS_PROFILE="${AWS_PROFILE:-map-bp}" \
    AWS_REGION="${AWS_REGION:-eu-central-1}" \
    DATABASE_URL="${DATABASE_URL:-sqlite://.dev/locotery_development.sqlite?mode=rwc}" \
    SESSION_SECRET="$(cat "$secret_file")" \
    nohup "$binary" start >"$log_file" 2>&1 &
  echo $! >"$pid_file"
}

wait_ready() {
  local pid
  pid="$(cat "$pid_file")"
  for _ in $(seq 150); do
    if curl -sf -o /dev/null "http://localhost:$port/login"; then
      echo "ready: http://localhost:$port (pid $pid, log $log_file)"
      return 0
    fi
    if ! kill -0 "$pid" 2>/dev/null; then
      break
    fi
    sleep 0.2
  done
  echo "server did not become ready; last log lines:" >&2
  tail -n 40 "$log_file" >&2
  exit 1
}

cargo build --bin locotery-cli
stop_server
start_server
wait_ready
