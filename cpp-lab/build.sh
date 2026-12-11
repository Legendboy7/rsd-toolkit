#!/usr/bin/env bash
# Build the lab with GCC/Clang on Linux or macOS.
#   ./build.sh          with ASan + UBSan
#   ./build.sh --plain  without sanitizers
set -euo pipefail
cd "$(dirname "$0")"

CXX="${CXX:-g++}"
SAN="-fsanitize=address,undefined -fno-omit-frame-pointer -g"
if [[ "${1:-}" == "--plain" ]]; then SAN=""; fi

mkdir -p build/vuln build/fixed
for f in vuln/*.cpp; do
  name="$(basename "${f%.cpp}")"
  # shellcheck disable=SC2086
  "$CXX" -std=c++20 -Wall -Wextra -O1 $SAN -fno-stack-protector -o "build/vuln/$name" "$f"
done
for f in fixed/*.cpp; do
  name="$(basename "${f%.cpp}")"
  # shellcheck disable=SC2086
  "$CXX" -std=c++20 -Wall -Wextra -O2 $SAN -o "build/fixed/$name" "$f"
done
echo "built $(ls build/vuln | wc -l) vulnerable and $(ls build/fixed | wc -l) hardened samples"
