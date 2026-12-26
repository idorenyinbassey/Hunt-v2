#!/usr/bin/env bash
set -Eeuo pipefail
ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
usage() {
  printf 'Usage: %s --web <port>\n' "${0##*/}" >&2
  printf 'Starts the local HUNT web placeholder on 127.0.0.1 only.\n' >&2
}
if [ "$#" -ne 2 ] || [ "$1" != "--web" ]; then usage; exit 2; fi
port="$2"
if [[ ! "$port" =~ ^[0-9]{1,5}$ ]] || (( 10#$port < 1 || 10#$port > 65535 )); then
  printf 'Error: port must be an integer from 1 to 65535.\n' >&2
  usage
  exit 2
fi
if ! command -v python3 >/dev/null 2>&1; then
  printf 'Error: python3 is required to run the local web server.\n' >&2
  exit 127
fi
exec python3 "$ROOT/web_server.py" --web "$((10#$port))"
