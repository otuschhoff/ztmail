#!/usr/bin/env bash
set -euo pipefail

mode=${1:-gate}
if [[ "$mode" != gate && "$mode" != report ]]; then
  echo "Usage: lint.sh [gate|report]" >&2
  exit 2
fi

baseline=10f974b02c984122789c558e1ee594b49d1297cd
if [[ "$mode" == gate ]] && ! git cat-file -e "$baseline^{commit}"; then
  echo "Missing fixed lint baseline $baseline; fetch full history before linting." >&2
  exit 2
fi

export CGO_ENABLED=0
platform=$(go env GOOS)
report_dir="dist/lint/reports/$platform"
mkdir -p "$report_dir"

dist/lint/golangci-lint config verify
dist/lint/golangci-lint linters --json > "$report_dir/linters.json"
dist/lint/golangci-lint run ./... \
  --issues-exit-code=0 \
  --output.text.path="$report_dir/full.txt" \
  --output.json.path="$report_dir/full.json"
echo "Full lint backlog (root): $report_dir/full.json (readable report: $report_dir/full.txt)"

(
  cd cmd/ztmail
  ../../dist/lint/golangci-lint run ./... \
    --config ../../.golangci.yml \
    --issues-exit-code=0 \
    --output.text.path="../../$report_dir/cmd-full.txt" \
    --output.json.path="../../$report_dir/cmd-full.json"
)
echo "Full lint backlog (cmd/ztmail): $report_dir/cmd-full.json (readable report: $report_dir/cmd-full.txt)"

if [[ "$mode" == gate ]]; then
  dist/lint/golangci-lint run ./... \
    --new-from-rev="$baseline" \
    --output.text.path=stdout \
    --output.json.path="$report_dir/new.json"
  (
    cd cmd/ztmail
    ../../dist/lint/golangci-lint run ./... \
      --config ../../.golangci.yml \
      --new-from-rev="$baseline" \
      --output.text.path=stdout \
      --output.json.path="../../$report_dir/cmd-new.json"
  )
fi
