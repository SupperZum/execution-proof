#!/bin/bash
# Isolate the measured EPERM build from stock sources and binaries.
set -euo pipefail
proof=$(realpath "$(dirname "$0")/../../..")
kit=$(realpath "$1")
patches=$(realpath "${3:?expected fault patch directory}")
dest=$(realpath -m "$2")
mkdir "$dest" "$dest/bin"
export CARGO_TARGET_DIR="$dest/target"
for repo in kata-launch-dev guest-components-prepared-dev; do
  mkdir "$dest/$repo"
  git -C "$proof/../$repo" archive HEAD | tar -x -C "$dest/$repo"
  git -C "$proof/../$repo" diff HEAD -- . | git -C "$dest/$repo" apply --allow-empty -
done
ln -s "$proof" "$dest/execution-proof-prototype"
git -C "$dest/kata-launch-dev" apply "$kit/overlay/qualification-eperm.patch" "$patches/kata-agent.patch"
git -C "$dest/guest-components-prepared-dev" apply "$patches/guest-preparation.patch"
cd "$dest/kata-launch-dev/src/agent"
cargo build --offline --locked -p kata-agent --no-default-features --features azure-snp-proof-startup --bin kata-agent-gcp-proof
cp "$CARGO_TARGET_DIR/debug/kata-agent-gcp-proof" "$dest/bin/"
cd "$dest/guest-components-prepared-dev"
cargo build --offline --locked -p confidential-data-hub --no-default-features --features azure-snp-production --bin gcp-proof-preparation
cp "$CARGO_TARGET_DIR/debug/gcp-proof-preparation" "$dest/bin/"
