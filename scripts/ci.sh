#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
python -m py_compile airdp_lib/*.py
python -m pyflakes airdp_lib
go build -o /tmp/airdp-agentd ./relay/agentd
go build -o /tmp/airdp-native ./relay/nativeworker
go build -o /tmp/airdp-relay ./relay/airdp-relay.go
go vet ./relay/agentd ./relay/nativeworker
go vet relay/airdp-relay.go
python -m unittest discover -s tests -v
