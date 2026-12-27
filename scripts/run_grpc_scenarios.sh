#!/bin/bash
# ==============================================================================
# Script to run comprehensive gRPC callout scenarios against Guarder (:8080)
# ==============================================================================
set -e

DIR="$( cd "$( dirname "${BASH_SOURCE[0]}" )" >/dev/null 2>&1 && pwd )"
PROJECT_ROOT="$(dirname "$DIR")"

cd "$PROJECT_ROOT"

if [ ! -f "bin/grpc_tester" ]; then
    echo "Building bin/grpc_tester..."
    go build -o bin/grpc_tester scripts/grpc_tester.go
fi

./bin/grpc_tester "$@"
