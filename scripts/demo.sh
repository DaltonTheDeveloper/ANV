#!/usr/bin/env bash
set -euo pipefail
GO=${GO:-go}
demo_dir=$(mktemp -d)
# Preserve all demo inputs and outputs for inspection; no source deletion.
echo "Synthetic demo workspace: $demo_dir"
"$GO" build -trimpath -o "$demo_dir/anv" ./cmd/anv
mkdir -m 700 "$demo_dir/owner" "$demo_dir/source" "$demo_dir/edited"
head -c 32 /dev/urandom > "$demo_dir/key"
chmod 0600 "$demo_dir/key"
printf 'API_KEY=synthetic-demo-only\n' > "$demo_dir/input.env"
printf 'before\n' > "$demo_dir/source/example.txt"
printf 'after\n' > "$demo_dir/edited/example.txt"
"$demo_dir/anv" import "$demo_dir/input.env" "$demo_dir/owner" "$demo_dir/public.anv" < "$demo_dir/key"
"$demo_dir/anv" list "$demo_dir/owner" < "$demo_dir/key"
"$demo_dir/anv" doctor "$demo_dir/owner" < "$demo_dir/key"
review_digest=$("$demo_dir/anv" stage "$demo_dir/source" "$demo_dir/snapshot" example.txt)
"$demo_dir/anv" export "$demo_dir/snapshot" "$demo_dir/edited" "$review_digest" "$demo_dir/review.patch"
echo 'Review public.anv and review.patch in the synthetic demo workspace.'
echo 'For real Docker and signed trusted-run acceptance: make verify-isolation'
