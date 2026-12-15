# Dedicated GCP trusted service

The optional service runs on the trusted authority host. The management host
receives public artifacts and RPC access. Keep authority and KBS signing keys,
TLS private keys, issuer state, and Google credentials on the trusted side.

Build the HTTPS service with `--features server --bin gcp-trusted-kbs`. The
composition uses the Trustee GCP evidence, policy, resource and credential
implementations. It selects Intel TDX at the service boundary. Requests cannot
select a verifier backend. The service accepts one process-local launch session
and exposes only the five operations under `/kbs/launch/gcp/v2/`.

## Configuration

Use separate Ed25519 keys for the authority and KBS proofs and a P-256 TLS key
for the HTTPS listener. Set the server name to the certificate's SAN. Select the
expected Compute instance identity independently of the quote.

[render-policies.py](render-policies.py) renders AS and KBS policies for one or
two distinct workload prefixes.

```sh
python3 render-policies.py --authority AUTHORITY --tenant TENANT \
  --container-role ROLE --workflow-id WORKFLOW \
  --resource-path REPOSITORY/TYPE/TAG \
  --workload-prefix WORKLOAD_PREFIX --output selected-policies
```

The AS policy requires the selected GCP TDX profile, a non-debug CPU quote,
`UpToDate` TCB, and current collateral. The KBS policy also binds the authority,
tenant, role, resource, workflow, method, and empty query. The AS authenticates
the quote and checks the boot, module, and report data before policy evaluation.

Fill [service.template.json](service.template.json) from authenticated C/D/A/V
and independent boot and module references. Match the AS policy digest with C
and the issuer configuration. Match the KBS policy, proof root, audiences,
issuers, resource, and workflow with the preparation configuration. The
`offline_collateral` input uses Trustee's `PlatformCollaterals` schema and must
contain the TDX early identity and collateral for the selected FMSPC.

## Intel TDX build inputs

On Ubuntu 24.04 amd64, use the sibling checkouts from the
[deployment guide](../../docs/run-prototype.md#prepare-a-gke-deployment).
Record both Git SHAs. Start in their parent directory with a new build
directory and a trusted, immutable location for the verifier libraries.

| Intel Noble package | Version | Provides |
| --- | --- | --- |
| `libsgx-dcap-quote-verify` | `1.26.100.1-noble1` | QVL runtime |
| `libsgx-dcap-quote-verify-dev` | `1.26.100.1-noble1` | Linker alias and `sgx_dcap_quoteverify.h` |
| `libsgx-headers` | `2.29.100.1-noble1` | `sgx_qve_header.h` used by bindgen |

The development package accepts newer SGX headers. Version 2.31 expands
`sgx_ql_qv_supplemental_t` to 1336 bytes while QVL 1.26 returns 672.
[prepare-qvl.sh](prepare-qvl.sh) fetches all three packages, verifies their
SHA-256 values before extraction, checks the runtime SHA-384 and compares
the C layout with the TDX runtime. It requires Bash, curl, dpkg-deb and cc.

```bash
set -euo pipefail
root=$PWD
service="$root/execution-proof-prototype/integration/gcp-trusted-services"
git -C execution-proof-prototype rev-parse HEAD
git -C trustee-launch-dev rev-parse HEAD
mkdir -p build
bash "$service/prepare-qvl.sh" "$root/build/qvl"
export SGX_SDK="$root/build/qvl/usr"
export LIBRARY_PATH="$SGX_SDK/lib/x86_64-linux-gnu"
export BINDGEN_EXTRA_CLANG_ARGS="-I$SGX_SDK/include"
QVL_LIBRARY="$LIBRARY_PATH/libsgx_dcap_quoteverify.so.1"
for package in build/qvl/*.deb; do dpkg-deb -f "$package" Package Version; done
readlink -f "$QVL_LIBRARY"
```

Expect `QVL 672, headers 672`. On a mismatch, check the selected
`sgx_qve_header.h`, remove conflicting compiler search paths from the build
environment and rebuild KBS and every worker in fresh Cargo target directories.
Keep the full supplemental data check in Trustee.

### Operator workers for offline replay

Use the same toolchain for both checkouts. The supervisor runs sealed worker
copies with a restricted environment. Embed the absolute library directory
in each operator worker and keep it in place for replay. The private service
below uses its own chroot path.

```bash
export RUSTUP_TOOLCHAIN=1.99.1
export CARGO_PROFILE_DEV_DEBUG=0
export CARGO_TARGET_DIR="$root/build/tdx-operator"
mkdir -m 700 "$CARGO_TARGET_DIR"
for worker in gcp-tdx-bootstrap-history-verifier gcp-tdx-hardware-verifier; do
  cargo rustc --locked --manifest-path trustee-launch-dev/Cargo.toml \
    -p verifier --no-default-features --features execution-quote-worker-tdx \
    --bin "$worker" -- -C "link-arg=-Wl,-rpath,$LIBRARY_PATH"
  env -u LD_LIBRARY_PATH ldd "$CARGO_TARGET_DIR/debug/$worker" | grep libsgx_dcap_quoteverify
done
cargo build --locked --manifest-path execution-proof-prototype/Cargo.toml \
  -p execution-proof-verifier --bin gcp-execution-proof-verifier
EXECUTION_WORKER="$CARGO_TARGET_DIR/debug/gcp-tdx-hardware-verifier"
BOOTSTRAP_WORKER="$CARGO_TARGET_DIR/debug/gcp-tdx-bootstrap-history-verifier"
sha384sum "$CARGO_TARGET_DIR/debug/gcp-execution-proof-verifier" \
  "$EXECUTION_WORKER" "$BOOTSTRAP_WORKER" "$QVL_LIBRARY"
```

Confirm both workers resolve the selected `.so.1`. Pin the reviewed worker
hashes independently of the evidence pack. Follow the [GCP TDX verifier
command](../../verifier/README.md#gcp-tdx) with these binaries. Compare
`event_id` and `record_sha384` to the original verdict. A successful replay
requires both quotes and currently valid collateral.

## Build the private runtime

Place the matching Trustee checkout at `../trustee-launch-dev` relative to this
repository. Use the [pinned inputs](#intel-tdx-build-inputs) above and run
the commands below from `integration/gcp-trusted-services`. The worker and
KBS builds run offline using the Cargo cache selected by `CARGO_HOME`.
Use a fresh output directory for each build. Packaging builds the KBS
binary with the worker receipt's SDK and library paths.

The worker receipt records the Cargo dependency and feature selection for each
worker build, hashes the local crates in those graphs, and identifies the build
tools, SDK headers and QVL input. Packaging recomputes this manifest from the
same checkouts and toolchain before creating the runtime directory. Rebuild the
workers if an input changed or the receipt predates this manifest.

```sh
python3 build-workers.py --cargo "$(rustup which cargo)" \
  --sgx-sdk "$SGX_SDK" --qvl-library "$QVL_LIBRARY" --output worker-build
python3 package-runtime.py --workers-build worker-build \
  --experiment "$EXPERIMENT_BINARY" --hosts-file "$TRUSTED_HOSTS" \
  --output trusted-runtime
```

The experiment executable must be named `onb17-qualification-experiment`.
Supply a hosts file with literal addresses for the private service endpoints.
For the journal-enabled Authority or verifier, also pass
`--journal-ca-bundle PATH` and `--journal-dns-server ADDRESS` using the deployment's
trusted CA bundle and resolver. This packages the CA file and resolver
configuration in the chroot inventory. Entries in the selected hosts file take
precedence over DNS.

The packager checks the selected worker binaries and source digests before
copying them, verifies that debug stripping preserves loadable bytes, and
copies the GNU loader and recursive shared-library dependencies into the
package. Workers use the fixed lookup path `/opt/onb17/trusted/lib` when
executed from sealed memfds. The selected software QVL profile consumes
explicit collateral. QvE, URTS and quote-provider modes are outside that profile.

## Start the service

Verify the package inventory before preparing an operator-owned chroot. Mount
proc and a private `/run`, provide `/dev/null`, and keep `/tmp` private. The
configuration and collateral paths must remain immutable for the service
lifetime. Keep private keys in owner-only files on the `/run` memory filesystem.
The Ed25519 proof loader requires PKCS#8 v2 with the public key.

```sh
env -i /usr/sbin/chroot "$ROOT" /opt/onb17/trusted/bin/gcp-trusted-kbs \
  --check-config /run/onb17/trusted/service.json
env -i /usr/sbin/chroot "$ROOT" /opt/onb17/trusted/bin/gcp-trusted-kbs \
  --check-startup /run/onb17/trusted/service.json
env -i /usr/sbin/chroot "$ROOT" /opt/onb17/trusted/bin/gcp-trusted-kbs \
  --serve /run/onb17/trusted/service.json --credential-stdin
```

Send the Google service-account JSON through a non-TTY pipe as a four-byte
big-endian length (1–65536), followed by the bytes and EOF. A local initializer
can alternatively provide a read-only, fully sealed memfd in the descriptor
range 128–4095 with `--credential-fd`. Keep credential bytes out of files,
arguments, environment, and logs. Supervise the foreground service and confirm
it has exited before removing private runtime state. The `https_listening`
marker indicates successful configuration and bind.

## Export policy evidence

Provide an empty owner-only archive directory. Before returning the signed
aggregate, the service persists the original captured AS and KBS inputs and
policies. Credential delivery adds the original signed public receipt to that
archive. The archive excludes credential bytes and their hashes. Exact retry
bytes preserve the existing record. Restart requires a new empty archive and
the issuer's durable authorization state.

Preserve the original bytes for the [GCP verifier](../../verifier/README.md#gcp-tdx).
A complete evidence pack also needs the signed boot artifacts, bootstrap,
image and admission evidence, producer qualification, and protected export.

[test-startup.py](test-startup.py) exercises TLS startup and rejected requests
on loopback. Pass `--binary`, `--collateral`, `--qvl-library-dir`, and
`--output`. The test uses ephemeral software keys and a deny policy.
