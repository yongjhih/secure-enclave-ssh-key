#!/usr/bin/env bash
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO_ROOT"

echo "[1/3] Running swift test with LLVM code coverage..."
swift test --enable-code-coverage

BIN_PATH="$(swift build --show-bin-path)"
PROFDATA="$BIN_PATH/codecov/default.profdata"
TEST_BIN="$(find "$BIN_PATH" -maxdepth 4 -path "*PackageTests.xctest/Contents/MacOS/*" -type f | head -n 1)"

if [ -z "$TEST_BIN" ] || [ ! -f "$PROFDATA" ]; then
  echo "Error: Could not locate Swift test binary or profdata." >&2
  echo "  BIN_PATH=$BIN_PATH" >&2
  echo "  PROFDATA=$PROFDATA" >&2
  echo "  TEST_BIN=$TEST_BIN" >&2
  exit 1
fi

echo "[2/3] Exporting LCOV to coverage/lcov.info..."
mkdir -p coverage
xcrun llvm-cov export \
  "$TEST_BIN" \
  -instr-profile="$PROFDATA" \
  -format=lcov \
  -ignore-filename-regex='\.build|Tests/' \
  > coverage/lcov.raw.info

python3 - "$REPO_ROOT" <<'PY'
import pathlib, sys
root = sys.argv[1].rstrip("/") + "/"
raw = pathlib.Path("coverage/lcov.raw.info").read_text(encoding="utf-8")
lines = []
for line in raw.splitlines():
    if line.startswith("SF:"):
        path = line[3:]
        if path.startswith(root):
            path = path[len(root):]
        lines.append("SF:" + path)
    else:
        lines.append(line)
pathlib.Path("coverage/lcov.info").write_text("\n".join(lines) + "\n", encoding="utf-8")
PY
rm -f coverage/lcov.raw.info

echo "[3/3] Generating covpages static report at docs/covpages/..."
LOCAL_COVPAGES="/Users/yongjhih/works/covpages/bin/covpages.js"
if [ -n "${COVPAGES_BIN:-}" ]; then
  COVPAGES_CMD=("$COVPAGES_BIN")
elif [ -n "${COVPAGES_SCRIPT:-}" ] && [ -f "$COVPAGES_SCRIPT" ]; then
  COVPAGES_CMD=(node "$COVPAGES_SCRIPT")
elif [ -f "$LOCAL_COVPAGES" ]; then
  COVPAGES_CMD=(node "$LOCAL_COVPAGES")
else
  COVPAGES_CMD=(npx -y covpages)
fi

"${COVPAGES_CMD[@]}" generate \
  --input coverage/lcov.info \
  --output docs/covpages \
  --title "secure-enclave-ssh-key Test Coverage" \
  --base-url "/secure-enclave-ssh-key/covpages/"

echo "Done! Coverage report generated at docs/covpages/index.html"
