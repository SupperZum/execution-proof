#!/bin/bash
set -euo pipefail
umask 077
proof=$(realpath "$(dirname "$0")/../../..")
kit=$(realpath "$1")
dest=$(realpath -m "$2")
mkdir "$dest"
python3 -B "$kit/pod-network/package-services.py" "$proof" "$kit" "$dest/roles" > "$dest/roles.json"
cp "$kit/pod-network/"{build-node-image.py,check-node-image.py,cri-fixture.go} "$dest/"
ln -s "$kit/pod-network/node-inputs" "$dest/node-inputs"
ln -s "$dest/roles/node-evidence.tar.gz" "$dest/node-evidence.tar.gz"
# Use a complete, non-verbose CRI fixture for the packaged node reader.
sed -i 's/Id: cid, PodSandboxId: sid,/Id: cid, PodSandboxId: sid, Labels: map[string]string{"io.kubernetes.pod.uid":pod.Uid}, ImageRef:"sha256:"+strings.Repeat("c",64),/' "$dest/cri-fixture.go"
(cd "$proof/../cloud-api-adaptor/src/cloud-api-adaptor" && GOPROXY=off go build -mod=readonly -o "$dest/cri" "$dest/cri-fixture.go")
(cd "$proof/../cloud-api-adaptor/src/cloud-api-adaptor" && CGO_ENABLED=0 GOPROXY=off go build -trimpath -mod=readonly -o "$dest/cid-reader" "$proof/integration/azure/qualification/cid/main.go")
sed -i '/include(cli, /a\    include(here / "cid-reader", "usr/bin/cid-reader")' "$dest/build-node-image.py"
env -u LD_LIBRARY_PATH python3 -B "$dest/build-node-image.py" "$dest/node-image" --inputs "$dest/files.json" > "$dest/oci.json"
python3 -B "$dest/check-node-image.py" "$proof" "$dest/cri" > "$dest/node-check.json"
