#!/usr/bin/env bash
set -euo pipefail
if [ "$#" -ne 1 ]; then
 echo 'Usage: scripts/demo-workspace.sh sha256:REVIEWED_TOOL_IMAGE_ID' >&2;exit 1
fi
GO=${GO:-go}
workspace_demo=$(mktemp -d)
echo "Synthetic coding workspace demo: $workspace_demo"
"$GO" build -trimpath -o "$workspace_demo/anv" ./cmd/anv
mkdir -m 700 "$workspace_demo/source"
printf 'module example.test/greeting\n\ngo 1.25.0\n' > "$workspace_demo/source/go.mod"
printf 'package greeting\nfunc Greeting() string { return "before" }\n' > "$workspace_demo/source/greeting.go"
printf 'package greeting\nimport "testing"\nfunc TestGreeting(t *testing.T) { if Greeting() != "after" { t.Fatal("wrong greeting") } }\n' > "$workspace_demo/source/greeting_test.go"
review_digest=$("$workspace_demo/anv" stage "$workspace_demo/source" "$workspace_demo/snapshot" go.mod greeting.go greeting_test.go)
cat <<'CODING_INPUT' | "$workspace_demo/anv" work "$workspace_demo/snapshot" "$review_digest" "$1" "$workspace_demo/review.patch" /bin/sh -s
sed -i 's/"before"/"after"/' greeting.go
CGO_ENABLED=0 GOMAXPROCS=1 GOMEMLIMIT=96MiB GOGC=25 /opt/go/bin/go test -p=1 ./...
CODING_INPUT
grep -q '"before"' "$workspace_demo/source/greeting.go"
echo "Originals unchanged. Review $workspace_demo/review.patch and apply manually if approved."
