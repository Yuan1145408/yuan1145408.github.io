#!/usr/bin/env bash
set -euo pipefail

if ! command -v g++ >/dev/null 2>&1; then
    echo "g++ not found. Install build-essential or Xcode Command Line Tools."
    exit 1
fi

echo "Compiling..."
g++ -std=c++17 -O2 -Wall -Wextra -o niao_demo cpp/niao_core.cpp cpp/niao_demo.cpp

echo "Build OK: ./niao_demo"
echo
./niao_demo
