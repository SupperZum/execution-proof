#!/bin/bash
# Run inside an otherwise empty network namespace. Keep all test identities ephemeral.
set -euo pipefail
umask 077
[[ $(ip -j link show | jq -cer 'map(.ifname)') == '["lo"]' ]]
here=$(realpath "$(dirname "$0")")
bin=$(realpath "${KUBERNETES_LOCAL_BIN:?}")
scheduler=$(realpath "${KUBE_SCHEDULER_BIN:?}")
test -x "${AZURE_AKS_RESERVATION_TEST:?}"
export AZURE_AKS_PEERPOD_CRD="${AZURE_AKS_PEERPOD_CRD:-$here/../../../../cloud-api-adaptor/src/peerpod-ctrl/chart/crds/confidentialcontainers.org_peerpods.yaml}"
test -s "$AZURE_AKS_PEERPOD_CRD"
tmp=$(mktemp -d)
pids=()
finish() {
    # All three processes own disposable fixture state. Bound shutdown even if
    # an API server can no longer reach its local etcd.
    for pid in "${pids[@]}"; do kill -KILL "$pid" 2>/dev/null || true; done
    for pid in "${pids[@]}"; do wait "$pid" 2>/dev/null || true; done
    rm -rf -- "$tmp"
}
trap finish EXIT
export PATH="$bin:$PATH" KUBECONFIG="$tmp/admin.config"
read -r client peer https < <(python3 -B - "$tmp" <<'PY'
from pathlib import Path
import json, secrets, socket, sys
tmp = Path(sys.argv[1])
sockets = [socket.socket() for _ in range(3)]
for sock in sockets:
    sock.bind(("127.0.0.1", 0))
ports = [s.getsockname()[1] for s in sockets]
print(*ports)
url = "https://127.0.0.1:" + str(ports[-1])
with (tmp/"authentication").open("x") as csv:
    for role, user in (("admin", "admin"), ("scheduler", "system:serviceaccount:control:proof-scheduler"),
                       ("worker", "system:serviceaccount:control:proof-worker"),
                       ("retirement", "system:serviceaccount:control:proof-retirement"),
                       ("controller", "system:serviceaccount:control:proof-controller"),
                       ("pod-issuer", "system:serviceaccount:control:proof-pod-issuer"),
                       ("verifier", "system:serviceaccount:control:proof-verifier"),
                       ("auditor", "system:serviceaccount:control:proof-auditor"),
                       ("caa", "system:serviceaccount:system:adaptor"), ("client", "submitter")):
        group = "system:masters" if role == "admin" else "system:authenticated"
        path = tmp/(role+".identity")
        path.write_text(secrets.token_hex(32))
        print(path.read_text(),user,role,group,file=csv,sep=",")
        (tmp/(role+".json")).write_text(json.dumps(dict(server=url,ca=str(tmp/"ca"),token=str(path))))
        cfg = dict(apiVersion="v1",kind="Config",clusters=[dict(name="private",cluster={
              "server":url, "certificate-authority":str(tmp/"ca")})],
              users=[dict(name=role,user=dict(tokenFile=str(path)))],
              contexts=[dict(name="local",context=dict(cluster="private",user=role))])
        cfg["current-context"] = "local"
        (tmp/(role+".config")).write_text(json.dumps(cfg))
PY
)
openssl req -x509 -newkey rsa:2048 -nodes -keyout "$tmp/key" -out "$tmp/ca" -days 1 \
    -subj /CN=localhost -addext subjectAltName=IP:127.0.0.1 >/dev/null 2>&1
"$bin/etcd" --data-dir "$tmp/db" --listen-client-urls "http://127.0.0.1:$client" \
    --advertise-client-urls "http://127.0.0.1:$client" --listen-peer-urls "http://127.0.0.1:$peer" > "$tmp/etcd.log" 2>&1 &
pids+=("$!")
case "${1:-series}" in
    series) admission=(--disable-admission-plugins=ServiceAccount); program=local-control.py ;;
    install) admission=(); program=local_install.py ;;
    *) exit 2 ;;
esac
"$bin/kube-apiserver" --bind-address=127.0.0.1 --secure-port="$https" --etcd-servers="http://127.0.0.1:$client" \
    --tls-cert-file="$tmp/ca" --tls-private-key-file="$tmp/key" --service-account-key-file="$tmp/key" \
    --service-account-signing-key-file="$tmp/key" --service-account-issuer=https://local.fixture \
    --token-auth-file="$tmp/authentication" --authorization-mode=RBAC "${admission[@]}" \
    --advertise-address=127.0.0.1 --service-cluster-ip-range=10.96.0.0/24 > "$tmp/api.log" 2>&1 &
pids+=("$!")
for _ in {1..65}; do
    if kubectl --request-timeout=1s get --raw /readyz >/dev/null 2>&1; then break; fi
    sleep 0.25
done
kubectl --request-timeout=3s get --raw /readyz >/dev/null
"$scheduler" --kubeconfig "$KUBECONFIG" --leader-elect=false --secure-port=0 > "$tmp/scheduler.log" 2>&1 &
pids+=("$!")
python3 -B "$here/$program" "$tmp"
