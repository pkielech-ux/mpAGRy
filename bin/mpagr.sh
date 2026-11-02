#!/bin/bash
# bin/mpagr.sh
cd "$(dirname "$0")/.." || exit 1
source .venv/bin/activate
export PYTHONUNBUFFERED=1
exec python3 main.py "$@"
