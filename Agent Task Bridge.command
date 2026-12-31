#!/bin/sh
# Open the local dashboard in the default browser.
cd "$(dirname "$0")" || exit 1
exec python3 -I ./agent-task-bridge ui
