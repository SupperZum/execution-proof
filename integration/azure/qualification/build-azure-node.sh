#!/bin/bash
# Build the Azure AKS node binaries from real tagged sources without overlays.
set -euo pipefail
umask 022
sources=$(realpath "${1:?Azure source directory required}")
destination=$(realpath -m "${2:?New output directory required}")
mkdir "$destination"
export CGO_ENABLED=0 GOWORK=off GOFLAGS= GOTOOLCHAIN=local
[[ $(go env GOOS)/$(go env GOARCH) == linux/amd64 ]]
opts=(-trimpath -buildvcs=false -mod=readonly)
cd "$sources/cloud-api-adaptor/src/cloud-api-adaptor"
go build "${opts[@]}" -tags=azure,azure_snp_aks -o "$destination/cloud-api-adaptor" ./cmd/cloud-api-adaptor
go build "${opts[@]}" -o "$destination/azure-pod-network" ./cmd/azure-pod-network
cd "$sources/cloud-api-adaptor/src/cloud-providers"
go build "${opts[@]}" -tags=azure,azure_snp_aks -o "$destination/azure-aks-ready" ./azure/cmd/aks-ready

# Generate Kata's defaults in a private copy. Its makefile reads the Git
# revision of the runtime checkout even when config-settings.go is absent.
runtime="$sources/kata-launch-dev"
staging=$(mktemp -d)
trap 'rm -rf -- "$staging"' EXIT
cp -aL "$runtime/src/runtime/." "$staging/"
cd "$staging"
GIT_DIR=$(git -C "$runtime" rev-parse --absolute-git-dir) GIT_WORK_TREE="$runtime" GIT_OPTIONAL_LOCKS=0 \
    make -B pkg/katautils/config-settings.go
sha384sum pkg/katautils/config-settings.go
go build "${opts[@]}" -tags=azure_snp_aks -o "$destination/containerd-shim-kata-v2" ./cmd/containerd-shim-kata-v2
cd "$destination"
for binary in cloud-api-adaptor containerd-shim-kata-v2 azure-aks-ready; do
    go version -m "$binary" | grep -E 'build[[:space:]]+-tags=(azure,)?azure_snp_aks$'
done
sha384sum azure-pod-network azure-aks-ready cloud-api-adaptor containerd-shim-kata-v2
