#!/bin/sh
# Tell the local Point app that the agent stopped.
curl -s -X POST http://127.0.0.1:4777/stop >/dev/null 2>&1 || true
