#!/usr/bin/env bash
# Extract the pinned Ubuntu Noble amd64 QVL inputs into a new private directory.
set -euo pipefail
umask 077
root=${1:?usage: prepare-qvl.sh NEW_DIRECTORY}
mkdir -- "$root"
cd -- "$root"
repo=https://download.01.org/intel-sgx/sgx_repo/ubuntu/pool/main

# SHA-256 values from Intel's signed noble/main/binary-amd64 index.
extract_package() {
    local section=$1 name=$2 version=$3 hash=$4
    local file="${name}_${version}_amd64.deb"
    curl -fsSL --proto '=https' --retry 3 "$repo/$section/$name/$file" -o "$file"
    printf '%s  %s\n' "$hash" "$file" | sha256sum -c -
    test "$(dpkg-deb -f "$file" Version)" = "$version"
    dpkg-deb -x "$file" .
}

dcap=1.26.100.1-noble1
extract_package libs libsgx-dcap-quote-verify "$dcap" \
    35ebc3d8a49158d1068e28762d6d639b3ec6caef868fca23a36ebed80933896d
extract_package devel libsgx-dcap-quote-verify-dev "$dcap" \
    5b7a45893a07b719308d8bf268a976f36f0d2363ef9e94b6d4192481d23f6b54
extract_package devel libsgx-headers 2.29.100.1-noble1 \
    b97ea07c3e7df9b6fdcd8f842bd602fdb2b9ec492c8dd81c0f16cf143b2dc3cc

lib=$PWD/usr/lib/x86_64-linux-gnu
echo '90dc9d13d0e48d11521a384c24d98f5fd6f9dced97507ae6fce1d53e41b64892940de4df7b05e82c9bf014a76db283d2  usr/lib/x86_64-linux-gnu/libsgx_dcap_quoteverify.so.1' | sha384sum -c -
cc -I"$PWD/usr/include" -L"$lib" -x c - -lsgx_dcap_quoteverify -o check-qvl <<'C'
#include <sgx_dcap_quoteverify.h>
#include <stdio.h>
int main(void) {
    uint32_t size = 0;
    if (tdx_qv_get_quote_supplemental_data_size(&size) != SGX_QL_SUCCESS)
        return 1;
    printf("TDX supplemental bytes: QVL %u, headers %zu\n",
           size, sizeof(sgx_ql_qv_supplemental_t));
    return size != 672 || size != sizeof(sgx_ql_qv_supplemental_t);
}
C
LD_LIBRARY_PATH="$lib" ./check-qvl
