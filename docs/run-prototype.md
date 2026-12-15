# Run the execution proof prototype

## Verify archived evidence offline

Retrieve the evidence pack and recorded verdict for the attempt. Supply the
trust context, challenge and verifier runtime from the relying party's trusted
sources. Follow the [offline verification procedure](../integration/collector/README.md#independently-verify-the-download)
to evaluate the pack and compare the resulting execution verdict and record
identity with the archived verdict.

For a fresh Intel TDX verifier build, use the [pinned QVL packages and
operator workers](../integration/gcp-trusted-services/README.md#intel-tdx-build-inputs).
Keep the relying party's original trust and challenge files for replay.

## Prepare a GKE deployment

Use an x86-64 Linux operator host with Git, Python 3.11+, Google Auth,
Requests, PyYAML, OpenSSH, OpenSSL, `jq`, `gcloud`,
`gke-gcloud-auth-plugin`, `kubectl` and `helm`. Install the compiler and
build dependencies in the [PodVM build guide](../integration/gcp-guest/README.md).

From a new workspace directory, select the execution-proof revision for the
deployment. Use the corresponding guest-components, Kata and Trustee commit
SHAs and repository URLs from its [GCP integration workflow](../.github/workflows/gcp-integration.yml).
The integrated build uses the sibling directory names below.

```bash
set -e
checkout_revision() {
  git init --quiet "$1"
  git -C "$1" fetch --quiet --depth=1 "$2" "$3"
  git -C "$1" checkout --quiet --detach FETCH_HEAD
  test "$(git -C "$1" rev-parse HEAD)" = "$3"
}

checkout_revision execution-proof-prototype "$EPP_URL" "$EPP_SHA"
checkout_revision guest-components-prepared-dev "$GC_URL" "$GC_SHA"
checkout_revision kata-launch-dev "$KATA_URL" "$KATA_SHA"
checkout_revision trustee-launch-dev "$TRUSTEE_URL" "$TRUSTEE_SHA"
# Stock CAA revision used for the Intel TDX run.
checkout_revision cloud-api-adaptor https://github.com/qlad-secure/cloud-api-adaptor.git \
  3a275852834a248e6bdc279498ad17bcbe7dcf1e
root=$PWD
mkdir -p build/bin inputs/public
```

Prepare the [Intel TDX build inputs](../integration/gcp-trusted-services/README.md#intel-tdx-build-inputs)
before building KBS or any TDX worker. The QVL runtime and development
packages both use `1.26.100.1-noble1`. Pin `libsgx-headers` separately to
`2.29.100.1-noble1` so bindgen and QVL agree on the supplemental data layout.

Obtain the deployment inputs before creating a Pod:

| Input | Contents |
| --- | --- |
| Kubernetes profile | Kata and PeerPod charts, worker settings for `kata-remote` and Nydus, the CRI readback helper, CAA Helm values and the Pod manifest. Build the GCP CAA OCI image from the checkout above. |
| Operator tools | The qualification driver and signer, the stock-CAA launch controller, evidence assembler and their configuration templates. The launch controller ties the Kubernetes Pod to its Compute instance and drives guest boot and admission. |
| Workload and trust | A signed encrypted OCI image with a platform manifest digest, its Cloud KMS key version, Authority/KBS policy, TLS and signing roots, and TDX collateral. Generate private keys and obtain credentials in your deployment. |

The [GKE deployment guide](../integration/gke/README.md) builds the standard
CAA image and the worker helpers from source and downloads the pinned Helm
charts. It also prepares the manifest renderer, signers and evidence
assembler in this repository. Keep deployment-specific configuration and
credentials in a private staging directory.

### Configure the cluster and PodVM

Set up GKE Standard with a dedicated amd64 Linux worker running containerd.
Install Kata with the `kata-remote` RuntimeClass and Nydus image handling. Label the
worker for the Kata and CAA DaemonSets. Configure access to the Kubernetes API,
the worker's CRI socket and the PodVM serial console. Make the registry and
Authority/KBS reachable on the deployment network and install the matching
registry CA on the worker. Select an Intel TDX-capable Compute zone and machine
type for the PodVM.
([GKE cluster setup](https://docs.cloud.google.com/sdk/gcloud/reference/container/clusters/create),
[Intel TDX configurations](https://docs.cloud.google.com/confidential-computing/confidential-vm/docs/supported-configurations))

Build the measured guest disk with the
[PodVM build guide](../integration/gcp-guest/README.md#2-prepare-the-build-tools-and-linux-source).
Keep its boot manifest, references, registry digest and TLS pins together.
Upload the disk archive to a new staging object and create the Compute image
with the features required by the guest profile. Set `PROJECT`, `GCS_URI`
and `PODVM_IMAGE` to the deployment project, staging URI and image name:

```bash
gcloud storage cp build/podvm/disk/disk.tar.gz "$GCS_URI"
gcloud storage objects describe "$GCS_URI" --format='value(generation)'
gcloud compute images create "$PODVM_IMAGE" --project "$PROJECT" \
  --source-uri "$GCS_URI" --architecture X86_64 \
  --guest-os-features TDX_CAPABLE,UEFI_COMPATIBLE,GVNIC,MULTI_IP_SUBNET
gcloud compute images describe "$PODVM_IMAGE" --project "$PROJECT" \
  --format='json(id,status,guestOsFeatures)'
```

Use the returned numeric image ID for the qualification and PodVM readbacks.
Qualify that image on Intel TDX, verify the bootstrap and execution quotes and
the protected export, then obtain independent review of the evidence and sign
the producer qualification (Q). Before opening the scheduling gate, verify the
Q signature, its binding to the selected boot profile and the validity of Q, the
certificates and the attempt credentials.
([Compute image flags](https://docs.cloud.google.com/sdk/gcloud/reference/compute/images/create))

### Launch with stock CAA

1. Install the PeerPod CRD and deploy the GCP CAA DaemonSet on the dedicated
   worker. Set the Compute project, zone, VPC resource path, subnet, TDX
   machine type and imported PodVM image in the CAA configuration. If the
   chart uses `imagePullPolicy: Never`, preload the OCI archive into the
   worker's containerd `k8s.io` namespace and check the exact image digest.
   Configure the relay's mTLS endpoints.
2. Give CAA its own Google Application Default Credentials for Compute and
   network operations. The PodVM starts without an attached Google service
   account. On the trusted host, initialize the
   [Authority](../issuer/README.md) and configure
   [KBS](../integration/gcp-trusted-services/README.md#configuration) for the
   same measurement, policy, workload and KMS key. Pass the scoped KMS
   credentials to KBS on stdin or a dedicated descriptor. After attestation
   and admission, CDH receives them through KBS and uses them for Cloud KMS.
3. Create one Pod with RuntimeClass `kata-remote`, a scheduling gate and the
   encrypted workload selected by digest. Capture its UID from the Kubernetes
   API. Prepare a fresh signed intent for the expected application spec and
   use the launch controller to open the gate. Bind the persisted Pod UID
   to the CAA PeerPod and the numeric Compute instance ID. Check that the
   instance has Intel TDX, the expected source image ID on its boot disk and
   an empty service-account list.
4. Drive the guest bootstrap, policy and admission exchanges through the
   controller. Check the application container ID against the designated
   worker's CRI readback before issuing the signed startup plan. Preserve
   the protected export and the original Authority/KBS receipts. Use the
   evidence assembler to produce the pack and preserve the independently
   selected trust configuration and challenge.

Run these commands from `integration/gke` after preparing the deployment
profile and the two operator configurations in the
[controller guide](../integration/gke/CONTROLLERS.md). Run `qualify` and
`launch` in their respective private service sessions.

```bash
python3 -B tools/controller/run.py qualify deployment.json qualification-operator.json
```

Follow [Review and sign the Intel TDX qualification](../integration/gke/CONTROLLERS.md#review-and-sign-the-intel-tdx-qualification)
to verify the evidence, record the review decision and sign Q. Then create
the gated Pod and schedule it with the second operator configuration.
Read back the new PodVM and bind the normal Authority and KBS configuration
to that instance before running `launch`.

```bash
python3 -B tools/controller/run.py schedule deployment.json pod-operator.json
python3 -B tools/controller/run.py describe-pod deployment.json pod-operator.json
python3 -B tools/controller/run.py launch deployment.json pod-operator.json
```

### Verify the new execution

Use the evidence assembler with the original protocol records and the
relying party's independently selected trust and challenge files.

Run the [GCP verifier](../verifier/README.md#gcp-tdx) with the resulting
`pack.json`, relying-party trust and challenge files, and both pinned TDX
workers and their SHA-384 hashes. Expect exit status `0`, `verified_exec`
and `exec_committed`. Compare the verified attempt, container ID, VM identity
and encrypted manifest digest with the operator's observations. To repeat the
test, use a new Pod UID, launch intent and verifier challenge.
