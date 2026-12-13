#!/bin/bash
# Build an unsigned local guest and derive PCR inputs. No signing key is used.
set -euo pipefail
umask 077
proof=$(realpath "$(dirname "$0")/../../..")
kit=$(realpath "$1")
assets=$(realpath "$2")
binaries=$(realpath "$3")
out=$(realpath -m "$4")
erofs=$(realpath "${5:?expected erofs tools directory}")
ref=$(realpath "${6:?expected platform boot reference directory}")
mkdir "$out"
stage="$out/stage"
mkdir -p "$stage/pod-network"
for item in bin image-inputs; do ln -s "$kit/$item" "$stage/$item"; done
ln -s "$binaries" "$stage/pod-network/bin"
ln -s "$kit/pod-network/native" "$stage/pod-network/native"
export PATH="$assets/sysroot/usr/bin:$PATH" BISON_PKGDATADIR="$assets/sysroot/usr/share/bison"
export M4="$assets/sysroot/usr/bin/m4" RUSTC=/bin/false C_INCLUDE_PATH="$assets/sysroot/usr/include"
export LIBRARY_PATH="$assets/sysroot/usr/lib/x86_64-linux-gnu"
guest="$proof/integration/gcp-guest"
python3 -B "$guest/build-init.py" --azure-pod-network --crypto-archive "$LIBRARY_PATH/libcrypto.a" \
  --crypto-includes "$C_INCLUDE_PATH" --output "$out/pid1"
python3 -B "$kit/pod-network/image-inputs.py" "$stage/pod-network" "$proof" "$out" "$kit/collector-fixture.pub"
seccomp="$kit/image-inputs/leaves/lib/x86_64-linux-gnu/libseccomp.so.2"
python3 -B "$guest/build-podvm.py" --files "$out/files.json" --config "$out/config.json" \
  --validator "$kit/bin/gcp-build-inputs" --libseccomp "$seccomp" --libseccomp-sha384 "$(sha384sum "$seccomp" | cut -d' ' -f1)" \
  --erofs-tools "$erofs" \
  --kernel-source "$assets/linux-028ef9c96e96197026887c0f092424679298aae8" \
  --kernel-config "$kit/pod-network/aks.config" --jobs 8 --output "$out/build"
python3 -B "$proof/integration/azure/qualify-boot.py" --platform-log "$ref/qualified-platform-event-log.bin" \
  --platform-log-sha256 "$(jq -er .event_log_sha256 "$ref/platform-provenance.json")" \
  --platform-db-certificate "$ref/qualified-platform-db.der" --db-certificate "$kit/image-inputs/boot-db.der" \
  --unsigned-uki "$out/build/kernel/bootx64.efi" > "$out/boot-reference.json"
