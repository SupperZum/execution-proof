# Qualification and launch controllers

The controllers use the same signed launch and serial protocol for every GCP
project. They operate on explicit deployment inputs, read identities through
authenticated GCP and Kubernetes clients, and stop on a mismatch. Run them
on the trusted operator host. The Authority process runs on that host with a
sanitized environment. Run the matching KBS service on an endpoint reachable
from the guest.

## Build and configure

Follow the Execution Proof run guide to clone the branches, build the measured
PodVM, build the independent TDX workers and import the Compute image. Follow
the [deployment guide](README.md) to deploy Kata and stock CAA. Build the
qualification and normal Authority binaries from this checkout:

```bash
cargo build --locked --manifest-path tools/qualification-experiment/Cargo.toml
cargo build --locked --manifest-path "$WORKSPACE/execution-proof-prototype/Cargo.toml" \
  -p execution-proof-issuer --features gcp --bin gcp-authority
```

Select the TLS endpoint names for Authority, KBS and the OCI registry. Create
new role keys and certificate pins for the deployment, or supply matching
operator-managed credentials. For the prototype signer, choose a fresh, canonical path directly under
`/tmp` for `PRIVATE_ROOTS`. The command creates both root directories.
Use the public root set to fill the boot and
service configs. Keep signing keys in their respective trusted domains.

```bash
python3 -B tools/controller/make-roots.py --output "$PUBLIC_ROOTS" --private "$PRIVATE_ROOTS" \
  --authority-dns "$AUTHORITY_DNS" --kbs-dns "$KBS_DNS" --registry-dns "$REGISTRY_DNS"
```

Copy `operator.example.json` to two files owned by the operator with mode 0600.
Use one file for qualification and a second for Pod launch. Keep state files,
archive directories, tenant intents and authority settings distinct. Leave
`archive` and the normal `issuer_store` paths unused before a run. Protect key
directories with mode 0700 and keys with mode 0600. Use the normal GKE kubeconfig
context emitted by `gcloud container clusters get-credentials` for this zonal
deployment. `image_id` is the numeric Compute image ID, encoded as a string.

Use one measured boot profile for both phases. Set `binding` to the boot
expectations JSON containing the `boot_binding` member. Set `manifest`,
`references`, `boot_config` and `producer_core` to the exact bytes shipped
with the image. Use the included effective spec examples to prepare the
qualification spec and the Pod spec for a manually signed intent. Automatic
Pod scheduling and launch derive the effective spec from the selected Pod. Set `serial_host_public_keys` to Google's authenticated
public-key list for the deployment region and pin its SHA-384. Confirm the
serial SSH public key is registered for this deployment's `serial_user`
and instance before opening a connection. Use known host keys and an
independently selected SSH endpoint for the dedicated GKE worker.

Provision `management_key` as one regular file, mode `0600`, owned by the
launch service's effective UID and GID. If the deployment bootstrap creates
this dedicated file under a separate identity, transfer ownership once
before starting the service. Run the preparer with the same effective UID
and GID as the launch service and enough privilege to change the file owner.
It checks the existing mode and changes ownership on the open file descriptor.

```sh
python3 -B tools/controller/prepare_management_key.py "$MANAGEMENT_KEY"
```

The launch worker checks access to the key before patching the Pod gate.

Both `launch` and `qualify` report `protected_export_available` once the
original export has been synced. If Stop or local cleanup fails after that
point, the command exits unsuccessfully and the archive retains the export.
Their output reports `"retirement": "external"`. The caller owns Pod or VM
retirement and its absence readbacks.

### Encrypted SNP Pod launch

Select `gcp_confidential_type: SEV_SNP` and the measured encrypted SNP
image with the early sandbox gateway and a pinned collector key. Register
the authentic serial-access identity for the PodVM. With CAA's static TLS
configuration, provision its trust bundle and pin a guest relay certificate
valid for `podvm-server`. Run the SNP controller
in the private systemd unit described below for the exact Kubernetes object.

```bash
python3 -B tools/controller/run.py launch-snp deployment.json snp-operator.json \
  --pod-name "$POD_NAME" --pod-uid "$POD_UID"
```

In the operator config, set `snp_trust_policy` to the independently
provisioned collector policy with the two per-instance fields omitted, and
`snp_policy_expires` to its Unix expiration. Set `snp_worker_path`,
`snp_worker_sha384` and `snp_ak_intermediate` to the pinned SNP worker
and the public Shielded AK issuer certificate in DER format. Use
`collector_tls` for the attempt-scoped mTLS endpoint and
`collector_public_key` for the public key pinned by the guest.

The tenant signs the Pod UID in the attempt ID before the controller opens
the scheduling gate. The controller checks the pending Kata candidate
against the selected container on the GKE worker. Authority commits the
Pod admission after authenticated key release and delivery. Both measured
roles check the receipt against the pending guest nonce. The collector
replays the original hardware evidence, commits it with its own receipt,
and returns the receipt for the measured guest to check before Stop.
The command leaves PodVM retirement to its caller. [SNP collector configuration](../collector/README.md#replay-encrypted-gcp-snp-proofs)

Use a separate user systemd service for each `qualify` and `launch` command.
Run it with `MemoryAccounting=yes`, `MemorySwapMax=0`, `MemoryZSwapMax=0`,
`LimitCORE=0` and `KillMode=control-group`. Set `unit` to the exact service
name in the form `onb17-private-<32 lowercase hexadecimal digits>.service`.
The controller checks the running service's cgroup before accessing the relay
key. `preflight` checks public input hashes and signatures without GCP calls.

```bash
python3 -B tools/controller/run.py preflight deployment.json qualification-operator.json
```

## Run a qualification VM

1. Create one standalone Intel TDX VM using the selected custom Compute
   image. Use gVNIC, no attached Google service account and an ephemeral
   boot disk. Register the operator serial key for this instance. Point
   `qualification_vm` at its exact instance name. The deployed policy,
   address and CA pins must match the measured profile. Use the output
   below for `boot_policy.expected_instance` in the experiment and KBS
   configs. Copy the integer `instance_id`, integer `numerical_project_id`
   and string `zone`.

   ```bash
   python3 -B tools/controller/run.py describe-qualification deployment.json qualification-operator.json
   ```

2. Fill `templates/experiment.example.json` using the typed
   `ExperimentConfig` in `tools/qualification-experiment/src/lib.rs`. Select the signed intent,
   exact artifact expectations, pre-grant worker and policy scope. The experiment
   requires `qexp-` for the workload ID, attempt ID, container ID and execution
   audience, and `application-init` for the container role. Allow the same
   prefix in the experimental KBS policy. Use a
   fresh state path and an experimental retirement cutoff that covers the
   run. Set `authority` to the experiment executable and its SHA-384.
   Configure the qualification Kata caller using
   `templates/qualification-relay.example.json`. Its client certificate
   and server pins must match the guest profile. Start KBS for this exact
   instance with the scoped decrypt credential. After staging these inputs,
   run the qualification controller in the private service:

   ```bash
   python3 -B tools/controller/run.py qualify deployment.json qualification-operator.json
   ```

3. Verify both TDX quotes using `templates/qualification-workers.example.json`
   and the independently constructed boot-binding SHA-384 from the boot
   manifest materialization. Match the worker results to the same measured
   profile and the direct VM you provisioned.

   ```bash
   python3 -B tools/controller/check-quotes.py "$QUALIFICATION_ARCHIVE" "$BOOT_CONFIG" \
     "$EXPERIMENT_CONFIG" "$COLLATERAL" "$BOOT_BINDING_SHA384" "$WORKERS_JSON" "$QUOTE_CHECK_DIR"
   ```

4. Record the numeric VM ID, boot disk ID, their names and the experiment's
   `retire_before` (Unix seconds). Retire that VM and disk before the cutoff.
   Check absence through authenticated Compute instance and disk reads for
   the recorded resources in the same project and zone. Preserve the readbacks
   and their time. An authorization error leaves retirement unconfirmed.
   Continue with the review below before scheduling a normal Pod.

## Review and sign the Intel TDX qualification

Q records a reviewer's acceptance of the producer for one measured boot
profile and validity window. The qualification VM supplies the evidence.
The normal GKE Pod gets its own identity, tenant intent, grant and execution
record. Use a new qualification when the measured profile changes or Q expires.

### Collect and review the evidence

Keep the original qualification archive, both worker responses from step 3,
the boot package and the Compute readbacks. `QUALIFICATION_ARCHIVE` is the
`archive` path in the qualification operator config. In the quote-check
result, require both `bootstrap_checked` and `execution_quote_checked` to
be true. On the trusted operator host set
`SIGNER` to the canonical path of the qualification signer built for this
workflow. Use canonical absolute paths throughout. Set `Q_DIR` to a fresh
output directory and `PROFILE_INPUTS` to a new directory for the public
profile inputs. Set `BOOT_CONFIG` and `PRODUCER_CORE` to the configuration
and producer core shipped with the image (the operator config's `boot_config`
and `producer_core`). Set `PE_FILE` to `kernel/bootx64.efi` in that PodVM
build directory. Set `BINDING_JSON` to the boot binding from the signed
artifact preparation. Its four digest fields bind the config, producer core,
artifact manifest and reference policy. Use the step 2 experiment config
with the independently selected artifact expectations.

```bash
set -euo pipefail
mkdir -m 700 "$Q_DIR" "$PROFILE_INPUTS"
EVIDENCE_DIR="$Q_DIR/review-evidence"
mkdir -m 700 "$EVIDENCE_DIR"
jq -e '.artifact_expectations' "$EXPERIMENT_CONFIG" > "$PROFILE_INPUTS/expectations.json"
cp "$BINDING_JSON" "$PROFILE_INPUTS/binding.json"
cp "$QUALIFICATION_ARCHIVE/manifest.json" "$PROFILE_INPUTS/signed-manifest.json"
cp "$QUALIFICATION_ARCHIVE/references.json" "$PROFILE_INPUTS/signed-references.json"
"$SIGNER" profile-check "$BOOT_CONFIG" "$PRODUCER_CORE" "$PROFILE_INPUTS" "$PE_FILE" \
  > "$Q_DIR/public-profile-check.json"
jq -e '.status == "PUBLIC_PROFILE_AUTHENTICATED_NOT_QUALIFIED"' "$Q_DIR/public-profile-check.json"
```

The reviewer prepares the following four public JSON receipts in `EVIDENCE_DIR`.
For each, identify the profile, record what was observed and reference the
original files by SHA-384. Keep the originals separately so another reviewer
can check the observations. The signer authenticates the receipt bytes. The
reviewer evaluates whether the evidence meets the deployment's trust policy.

| Receipt | What to check against the original evidence |
| --- | --- |
| `artifact-closure.json` | Match the qualification VM's boot disk source image ID to the imported image. Check the archive digest in `disk/import-manifest.json` from that build. Record the verified boot binding and digests of the producer core, signed manifest, references and profile-check result. |
| `firmware-causality.json` | Match the firmware MRTD to the authenticated Google firmware endorsement and check the selected Intel module policy. Check the binding in both `bootstrap-history-response.json` and `execution-hardware-response.json` from step 3 against the authenticated profile. Preserve the endorsement and worker-response digests. |
| `producer-isolation.json` | Trace the measured producer core and boot policy to the recorder in the guest. Review the protected record, controller receipt and execution quote. Record what supports process separation and whether recorder impersonation was tested. |
| `no-state-copy.json` | Inspect the kernel build's suspend settings, the actual VM's restart and host-maintenance settings, the migration support for its machine type, and retirement of its VM and disk. Record the scope of these observations and any untested snapshot or restore behavior. |

From `integration/gke`, start the fifth receipt with the
[review template](templates/qualification-review.example.json).

```bash
REVIEW="$EVIDENCE_DIR/qualification-review.json"
cp templates/qualification-review.example.json "$REVIEW"
(cd "$EVIDENCE_DIR" && sha384sum artifact-closure.json firmware-causality.json producer-isolation.json no-state-copy.json)
```

Fill `evidence_refs` with those four digests. Take `boot_binding_sha384`
from `public-profile-check.json`. Take `pe_sha384` from
`expectations.json`'s `pe_authenticode_sha384` and take `firmware_mrtd`
and `module_policy_sha384` from the same file. Use the selected qualification
issuer, a fresh qualification ID, the reviewer's ID and the deployment's
`PROOF_WORKFLOW_ID`. Set `experiment_namespace` to `PROOF_QUALIFICATION_PREFIX`
and `normal_namespace` to `PROOF_WORKLOAD_PREFIX`. Put the retired VM's numeric
ID in a JSON **string** and the observed retirement time in `retired_at`.

Choose the validity window and the operator's absolute deadline in Unix
seconds before confirming the review. Copy `experimental_retire_before`
from the experiment's `retire_before`. Set `not_before` strictly after
that cutoff. Set `expires` within the approved deadline and allow time for
the normal launch. The controller checks that Q covers the remaining launch
timeout. Keep the receipt pending until the reviewer accepts this exact
profile, including any documented limits. On acceptance, enter the actual
confirmation time in `reviewed_at` and set `decision` to
`accepted_exact_profile_d5_d7`. The signer requires
`retired_at <= reviewed_at <= not_before`. Run `check` and `sign` once the
window opens and within 120 seconds of both confirmation and `not_before`.
If that interval is missed, obtain a fresh review confirmation for a new
window. Preserve the original receipts and decisions.

### Create the signing inputs and verify Q

Prepare these commands before the review window opens. Set
`QUALIFICATION_ISSUER` and `ABSOLUTE_DEADLINE` from the operator's approved
configuration. Supply the deadline as an integer. `PUBLIC_ROOTS` and `PRIVATE_ROOTS` are the directories used
by `make-roots.py` before building the image. Its `qualification.pub` is the
32-byte raw Ed25519 key pinned in the boot configuration. Its matching
`qualification.pk8` is the 83-byte PKCS#8 v2 private key. The signer requires
that key at `/tmp/<operator-owned-directory>/qualification.pk8`, directory
mode 0700 and file mode 0600. Keep it on the signing host. Use the public
key and public evidence for subsequent checks.

After finalizing the review, generate the unsigned statement and the operator
selection. The review digest covers the exact bytes of the fifth file. Keep
all five files unchanged after hashing. Store other files outside `EVIDENCE_DIR`.

```bash
UNSIGNED_Q="$Q_DIR/qualification.unsigned.json"
SELECTION="$Q_DIR/qualification-selection.json"
SIGNED_Q="$Q_DIR/qualification.signed.json"
QUALIFICATION_PUBLIC_KEY="$PUBLIC_ROOTS/qualification.pub"
review_sha=$(sha384sum "$REVIEW" | cut -d' ' -f1)

jq --arg digest "$review_sha" '{
  version: 1, purpose: "qlad.execution-proof.gcp-producer-qualification.v1",
  profile: "onb17.gcp-exact-profile-d5-d7.v1", claim: "exact_profile_boot_producer_d5_d7_qualified"
} + {qualification_id, issuer, boot_binding_sha384, pe_sha384, firmware_mrtd, module_policy_sha384, validity}
  + {evidence_refs: (.evidence_refs + {qualification_review_sha384: $digest})}' "$REVIEW" > "$UNSIGNED_Q"

jq --arg digest "$review_sha" --arg issuer "$QUALIFICATION_ISSUER" --argjson deadline "$ABSOLUTE_DEADLINE" \
  --slurpfile boot "$BOOT_CONFIG" --slurpfile profile "$Q_DIR/public-profile-check.json" \
  --slurpfile exp "$PROFILE_INPUTS/expectations.json" '{
    version: 1, purpose: "onb17.manual-qualification-selection.v1",
    review_sha384: $digest, absolute_deadline: $deadline,
    expected: {issuer: $issuer, qualification_public_key: $boot[0].roots.qualification_public_key,
      boot_binding_sha384: $profile[0].boot_binding_sha384, pe_sha384: $exp[0].pe_authenticode_sha384,
      firmware_mrtd: $exp[0].firmware_mrtd, module_policy_sha384: $exp[0].module_policy_sha384,
      evidence_refs: (.evidence_refs + {qualification_review_sha384: $digest})}
  } + {reviewer, experiment_namespace, normal_namespace, workflow_id,
       retired_instance_id, retired_at, experimental_retire_before}' "$REVIEW" > "$SELECTION"

"$SIGNER" check "$UNSIGNED_Q" "$SELECTION" "$EVIDENCE_DIR" "$QUALIFICATION_PUBLIC_KEY"
"$SIGNER" sign "$UNSIGNED_Q" "$SELECTION" "$EVIDENCE_DIR" "$QUALIFICATION_PUBLIC_KEY" \
  "$PRIVATE_ROOTS/qualification.pk8" "$SIGNED_Q"
"$SIGNER" check-signed "$SIGNED_Q" "$SELECTION" "$EVIDENCE_DIR" "$QUALIFICATION_PUBLIC_KEY" \
  > "$Q_DIR/qualification-check-signed.json"
jq -e '.status == "SIGNED_REVIEW_DECISION_AUTHENTICATED" and .qualification_signed == true' \
  "$Q_DIR/qualification-check-signed.json"
```

Use a fresh `SIGNED_Q` path. In the [Pod operator configuration](operator.example.json),
set `signed_q`, `selection`, `evidence_dir` and `qualification_public_key` to the
paths above. Pin `qualification_checker.path` and its `sha384` to this signer.
Use the reviewed `selection.expected` for the normal Authority's
[`qualification` expectations](templates/issuer.example.json). Keep the signed
Q and the public bundle with the run. If the signer prints
`qualification decision signer rejected`, rerun `check` on the unsigned
inputs while the window is live. Check the five filenames and byte digests,
the review and cutoff times, and the key pinned in the boot config. If
`check` passes but `sign` fails, check the private key path and permissions,
the fresh output path, and the remaining review window.

The signed check returns
`execution_verified: false` at this stage. Verify the fresh Pod's execution
with the [independent verifier](../../docs/run-prototype.md#verify-the-new-execution).

## Launch the gated Pod and archive the proof

For automatic intent issuance, use the [event UID scheduling command](#schedule-with-an-automatically-issued-intent).
The sequence below accepts a previously signed intent.

1. Create `rendered/pod.yaml` with the scheduling gate intact. In the Pod
   operator JSON set `authority` to the normal Authority executable and its
   SHA-384, set the live Q and reviewed selection, and use a new signed
   tenant intent for the Pod spec. Choose a fresh receipt path for each new Pod.
   The scheduler records the Pod UID, context, PodVM image ID and signed Q digest
   before removing the gate.

   ```bash
   kubectl --context "$CONTEXT" create -f rendered/pod.yaml
   python3 -B tools/controller/run.py schedule deployment.json pod-operator.json
   ```

2. When CAA creates the PeerPod and TDX instance, obtain its bound identity
   and set it in the normal Authority and KBS configs. Fill
   `templates/issuer.example.json` using `GcpIssuerConfig` in Execution Proof. Start
   KBS using the matching configuration and scoped decrypt credential.
   Enable serial input for this exact PodVM using the operator's registered
   key, without replacing unrelated SSH metadata. The worker must have the
   two supplied worker tools accessible via the configured, authenticated
   SSH connection.

   ```bash
   python3 -B tools/controller/run.py describe-pod deployment.json pod-operator.json
   ```

3. Run the launch controller in its private service. It rejects an
   attached Google service account and an unexpected source image, starts
   the CAA heartbeat, binds the app CID to authenticated CRI readback, and
   archives the protected export before acknowledging it. After archival it closes
   the heartbeat helper and checks its exit status before sending Stop. A failed
   heartbeat is reported even when the export has already been acknowledged.

   ```bash
   python3 -B tools/controller/run.py launch deployment.json pod-operator.json
   ```

4. Prepare the relying-party trust and challenge from the independent
   readbacks and original Authority selections. Fill the public pack
   selection and assemble the evidence as described in the deployment guide.
   Run the GCP verifier against the assembled pack with both pinned TDX
   workers. Use `verified_exec / exec_committed` for the expected attempt,
   VM, CID and encrypted digest as the acceptance condition.

If scheduling is interrupted, rerun `schedule` with the same operator configuration
and receipt. It checks the receipt against the current Pod UID and deployment inputs.
If the gate is already gone it returns success. If the original gate is present it
retries the guarded patch. A replacement Pod requires a fresh intent and private store.

## Inspect Pod inputs before signing

Run the following command while the Pod still has its scheduling gate.

```bash
python3 -B tools/controller/run.py select-intent-inputs deployment.json pod-operator.json --pod-name proof-1
```

The command reads the named Pod in the `execution-proof` namespace through the
configured Kubernetes context. It checks the single-container profile in
`templates/pod.yaml` and the exact workload image reference in the deployment.
The JSON result includes the Pod UID and resource version, the selected manifest
digest, and the effective OCI spec with the Pod hostname. The SHA-384 covers
the UTF-8 bytes of the decoded `effective_spec` string. This read-only operation
selects inputs for the first container start.

## Issue an intent for a gated Pod

Assign one stable `intent_cluster_id` to the authenticated cluster. Configure
all issuers for that cluster to use the same existing `intent_store` directory
on the trusted controller host. The directory must be owned by the controller
user with mode 0700 on a local filesystem that supports SQLite locking.
Keep its `attempts.sqlite` across restarts for the lifetime of the attempts.

Configure `intent_signer` with the executable path and SHA-384 of the
prototype signer and `tenant_key` with its provisioned `tenant.pk8` path.
The signer expects that file in an owner-only directory directly under
`/tmp` and checks the key against `tenant_public_key`. Set `intent_ttl_seconds`
to 1–3600 seconds. The signed qualification sets the upper expiry bound.
The issuer configuration supplies the tenant, audience, authority, boot
binding and policy hashes. Use the same public key and policy settings when
initializing the Authority for the selected PodVM.

```bash
python3 -B tools/controller/run.py issue-intent deployment.json pod-operator.json --pod-name proof-1
```

The command reads the gated Pod, verifies its selected profile and signed
qualification, and writes the signed tenant intent to stdout after committing
its receipt. The receipt key contains the cluster identity, namespace, Pod
UID, container name and start number. Repeating the command for the same
inputs while the intent is valid returns the original bytes. A change to the
bound inputs or an expired intent stops issuance for that key. A replacement
Pod with a new UID receives fresh workload and attempt IDs. Both IDs start
with the checked qualification selection’s `normal_namespace`, followed by
independent random suffixes. Configure the pack assembler with the same
`PROOF_WORKLOAD_PREFIX`. Recovery rejects a stored intent with an incompatible
ID and preserves its signed bytes.

## Schedule with an automatically issued intent

Pass the name and UID from the Kubernetes event to the controller. Use a distinct
`pod_receipt` path for each Pod UID and retain the shared `intent_store` across
deliveries. Configure the signer and issuer as described above.

```bash
python3 -B tools/controller/run.py schedule deployment.json pod-operator.json \
  --pod-name "$POD_NAME" --pod-uid "$POD_UID"
```

Set `launch_queue` to the same persistent directory on the scheduler and
launch worker. The scheduler re-reads the Pod, commits or recovers its signed
intent, writes its scheduling receipt, and queues the attempt. Replaying the
original event publishes the same receipt. A successful schedule response
contains `queued: true`. The Pod stays gated until a worker claims it.

Start the worker with the same event name, UID and receipt path. It validates
the Pod and qualification before opening the gate with a conditional patch.
It then waits for CAA to create the corresponding PeerPod.

```bash
python3 -B tools/controller/run.py launch deployment.json launch-operator.json \
  --pod-name "$POD_NAME" --pod-uid "$POD_UID"
```

Launch reads the scheduled Pod from the Kubernetes API and derives its effective
OCI spec. It retrieves the original signed intent from `intent_store`, verifies
its signature and validity, and compares the full scheduling receipt before
contacting the Authority. The Authority receives the committed intent bytes
in its normal Begin request. The guest startup protocol uses the verified spec.
This command requires neither a tenant signing key nor external `signed_intent`
and `effective_spec` files.

The default deployment grants CAA permission to update Pod finalizers for
`proof-1`. For another Pod name, grant that permission for its exact name and
install a heartbeat helper built from this version.

### Run the Pod scheduler as a service

Run the scheduler under the tenant issuance identity. Give it a service
kubeconfig for the selected cluster, a namespaced Role for get/list/watch
on Pods, and read access to the configured GCP project and Compute image.
Provision the intent store and an owner-only receipt directory on persistent
local storage, one pair per cluster. Supply the approved profile and signing
inputs using the same operator settings as the automatic schedule command.

```sh
python3 -B tools/controller/pod_scheduler.py deployment.json pod-operator.json \
  --receipts /var/lib/execution-proof/scheduler/receipts
```

The scheduler lists Pods in the execution-proof namespace, watches from the
list resource version and relists on disconnection. It revalidates each named
Pod and event UID before issuing an intent. The receipt for each first start
is stored under its Pod UID. An already-open gate is reconciled against the
saved receipt. The process writes scheduling outcomes to stdout. The launch worker requires its own credentials.

Render with `--namespace-finalizers` for a dedicated proof namespace that
accepts arbitrary supported Pod names. This grants the CAA service account
only update on pods/finalizers in that namespace. Without the flag the
existing single-name grant applies.

Set `launch_queue` in both scheduler and automatic launch settings to the
same absolute owner-only directory on persistent storage. The scheduler
persists the intent and receipt before queueing the Pod UID. The Pod stays
gated until the launch worker claims the receipt, validates the Pod and Q,
and passes its preflight. Give the worker patch access for the intended
Pod and set `schedule_receipts` to the directory passed to the scheduler as
`--receipts`. Set `worker.single_guest` to the installed worker guard and
`profile_probe` to the pinned transport for the trusted profile helper.
Start the worker in its private no-swap unit before submitting the Pod.

```sh
python3 -B tools/controller/run.py launch-worker deployment.json launch-operator.json
```

Each single-guest worker handles one queued attempt. Pin the Pod with
`nodeSelector.kubernetes.io/hostname` on the dedicated node. The
[GKE DaemonSet installer](worker/daemonset/README.md) installs the worker
files and socket on every new proof node. To prepare a worker manually,
build `worker/single-guest/main.go` in the CAA Go module, install it as
`/run/execution-proof/single-guest` and install `worker/check-runtime.sh` in
the same directory. Provision `/var/lib/onb17-single-guest` once as root,
mode 0700, on persistent storage. Install the adjacent systemd service and
socket, start the socket, and apply `templates/kata-single-guest-values.yaml`
after the base Kata Helm values. The CAA endpoint stays at
`/run/peerpod/hypervisor.sock`. The guard reads the CRI bundle for the
original Pod UID and durably consumes the start allowance before forwarding
StartVM. Stopping the sandbox and restarting the daemon preserve that record.

Use a fixed authenticated command for the helper's
`tools/controller/profile_probe.py SETTINGS`. Its settings refer to the
local pinned Authority and KBS binaries, a prepared probe policy, the
signed Q and KBS config. The helper validates its KBS proof/TLS keys and
opens a disposable Authority store. The actual launch needs a distinct
Authority store and both policies bound to the newly observed Compute ID.
Set `gce_read_identity` to the controller service account's email for
direct read-only Resource Manager and Compute API requests. The worker
checks the attached service account, project and zone in GCE metadata.
Use the worker's own Compute and Kubernetes credentials and its scoped
SSH identity for the node guard. Gate preflight loads the collector mTLS
client settings locally. The collector authorizes the launch worker's
receipt lookup during delivery, which can retry independently of launch.

The first worker commits its claim before attempting launch. The queue
permits one claimed launch at a time. A crash leaves a durable claim;
reconcile the original execution against Authority and guest evidence
before admitting further work. Check the phase and fixed failure reason
with a read-only query against launch.sqlite:

```sh
sqlite3 -readonly "$LAUNCH_QUEUE/launch.sqlite" \
  'SELECT cluster, uid, attempt, phase, reason FROM launches ORDER BY rowid;'
```

A ready row awaits a worker. An exported row records the controller's
protected-export outcome. Delivery, guest receipt verification and the
independent execution verdict have their own records.
