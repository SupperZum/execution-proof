#!/bin/bash
# Isolate the measured EPERM build from stock sources and binaries.
set -euo pipefail
umask 077
proof=$(realpath "$(dirname "$0")/../../..")
patches=$(realpath "$(dirname "$0")")
[[ $# = 1 ]]
dest=$(realpath -m "${1:?empty output directory required}")
mkdir "$dest" "$dest/bin"
export CARGO_TARGET_DIR="${AZURE_FAULT_TARGET:-$dest/target}"
[[ "$CARGO_TARGET_DIR" = /* && "$CARGO_TARGET_DIR" != "$proof/"* ]]
for repo in kata-launch-dev guest-components-prepared-dev; do
  mkdir "$dest/$repo"
  git -C "$proof/../$repo" archive HEAD | tar -x -C "$dest/$repo"
  git -C "$proof/../$repo" diff HEAD -- . | git -C "$dest/$repo" apply --allow-empty -
done
ln -s "$proof" "$dest/execution-proof-prototype"
git -C "$dest/kata-launch-dev" apply "$patches/exec-denial.patch" "$patches/kata-errno.patch"
git -C "$dest/guest-components-prepared-dev" apply "$patches/preparation-errno.patch"
cd "$dest/kata-launch-dev/src/agent"
cargo build --offline --locked -p kata-agent --no-default-features --features azure-snp-proof-startup --bin kata-agent-gcp-proof
kata="$CARGO_TARGET_DIR/debug/kata-agent-gcp-proof"
for src in final_task_runtime.rs azure_snp_role.rs gcp_rpc.rs; do
  grep -Fq "/src/agent/src/$src" "$kata.d"
done
grep -Fq '/rustjail/src/final_task.rs' "$kata.d"
grep -aFq EXER "$kata"
grep -aFq onb17_execveat_frame "$kata"
cargo test --offline --locked -p kata-agent --no-default-features --features azure-snp-proof-startup --bin kata-agent-gcp-proof execveat_frame
install -m 0700 "$kata" "$dest/bin/"
cd "$dest/guest-components-prepared-dev"
cargo build --offline --locked -p confidential-data-hub --no-default-features --features azure-snp-production --bin gcp-proof-preparation
preparation="$CARGO_TARGET_DIR/debug/gcp-proof-preparation"
grep -Fq '/gcp_production/azure_snp.rs' "$preparation.d"
grep -aFq onb17_execveat_frame "$preparation"
cargo test --offline --locked -p confidential-data-hub --no-default-features --features azure-snp-production,bin,ttrpc,kms_unwrap --lib execveat_denial
install -m 0700 "$preparation" "$dest/bin/"
cd "$dest/bin"
sha384sum kata-agent-gcp-proof gcp-proof-preparation
