"""Independent public inputs for a single private AKS deployment."""
from hashlib import sha256, sha384
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile
import time
from uuid import UUID

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization


WRITERS = {"authority","pod-issuer","collector"}
ROLES = WRITERS | {"controller","verifier"}
JOBS = {"accept-" + key: ("proof-b" if key=="b" else "proof-a",
        {"denial":"kbs-denial","eperm":"post-pull-eperm"}.get(key,"stock"))
        for key in ("a","a-retry","b","aprime","denial","eperm","ack","ack-foreign","ack-stop","autonomy")}


def read(path):
    return json.loads(path.read_bytes())


def require(condition, message):
    if not condition:
        raise ValueError(message)


def check(stand, now):
    policy, deployment = stand["policy"], stand["deployment"]
    require(stand["not_before"] <= now < stand["expires"], "closed deployment")
    require(set(policy["profiles"]) in ({"stock"},{"stock","fault"}), "profiles")
    require(set(deployment["gallery"]) == set(policy["profiles"]), "gallery rights")
    require(len(set(deployment["gallery"].values()))==len(policy["profiles"]), "gallery collision")
    for profile, version in deployment["gallery"].items():
        prefix = deployment["scope"].lower()+"/providers/microsoft.compute/galleries/"
        require(version.lower().startswith(prefix) and re.fullmatch(
            r"[a-z0-9_.-]+/images/[a-z0-9_.-]+/versions/[0-9]+\.[0-9]+\.[0-9]+",version.lower()[len(prefix):]), "gallery scope")
        boot = policy["profiles"][profile]
        require(len(boot["boot_pcrs_hex"])==7 and all(re.fullmatch("[0-9a-f]{64}",v)
            for v in [*boot["boot_pcrs_hex"],boot["uki_pe_sha256"],boot["secure_boot_db_signer_sha256"]]), "boot")
    require(len({p["uki_pe_sha256"] for p in policy["profiles"].values()})==len(policy["profiles"]), "mixed guest")
    clients = deployment["clients"]
    require(set(clients)==ROLES and len({UUID(v) for v in clients.values()})==5, "role identities")
    containers = deployment["containers"]
    require(set(containers)==WRITERS and len(set(containers.values()))==3 and all(
        re.fullmatch("[a-z0-9][a-z0-9-]{1,61}[a-z0-9]",v) for v in containers.values()),"journal isolation")
    if "accept-a-retry" in stand["jobs"]:
        require(stand["jobs"] == ["accept-a","accept-a-retry"] and set(policy["profiles"]) == {"stock"},
                "retry requires a dedicated stock deployment")
    faults = stand.get("autonomous", {}).get("scenarios", [])
    require(faults == sorted(set(faults)) and set(faults) <= {"kbs-denial", "post-pull-eperm"}
            and ("post-pull-eperm" not in faults or "fault" in policy["profiles"]), "fault scenarios")
    require(set(stand["jobs"]) <= set(JOBS) and stand["jobs"] and
            ("accept-eperm" not in stand["jobs"] or "fault" in policy["profiles"]), "job authorization")
    require(set(deployment["packages"])==ROLES and all(re.fullmatch(r"[0-9a-f]{96}",value)
            for value in deployment["packages"].values()), "package pins")
    require(set(policy["revisions"])=={"execution-proof-prototype","cloud-api-adaptor","guest-components-prepared-dev",
                                      "kata-launch-dev","trustee-launch-dev"} and
            all(re.fullmatch("[0-9a-f]{40}",v) for v in policy["revisions"].values()),"source revisions")
    require(deployment["region"]=="eastus" and deployment["cluster"].lower().startswith(
        deployment["scope"].lower()+"/providers/microsoft.containerservice/managedclusters/"), "AKS scope")
    host = deployment["loginServer"]
    require(re.fullmatch(r"[a-z0-9]{5,50}(-[a-z0-9]+)?\.azurecr\.io",host), "ACR host")
    require(set(policy["images"])=={"aks-installer","aks-caa","node-evidence","encrypted-app"}, "OCI roles")
    prefix=deployment["scope"].lower()+"/providers/microsoft.containerregistry/registries/"
    require(deployment["registry_id"].lower().startswith(prefix) and re.fullmatch(
        "[a-z0-9]{5,50}",deployment["registry_id"].lower()[len(prefix):]), "ACR scope")
    for name,ref in policy["images"].items():
        require(ref.startswith("acceptance/"+name+"@"), "incorrect OCI repository")
        require(re.fullmatch(r"[a-z0-9/_-]+@sha256:[0-9a-f]{64}",ref), "unpinned OCI")
    require(re.fullmatch("[0-9a-f]{64}", policy["config_sha256"]) and
            policy["config_sha256"] in policy["registry_objects"], "encrypted OCI config pin")
    keys = policy["keys"]
    require(set(keys)=={"policy","authority","tenant","collector","kbs"} and
            len({bytes(k) for k in keys.values()})==5 and all(len(k)==32 and any(k) for k in keys.values()),
            "key isolation")
    from ipaddress import IPv4Address
    require(all(IPv4Address(addr).is_private for addr in deployment["addresses"].values()), "public address")
    require(set(deployment["addresses"])==ROLES and len(set(deployment["addresses"].values()))==5,
            "private DNS routes")
    return policy, deployment


def load(run, now):
    # The digest is provisioned by the approving party outside the rendered directory.
    raw = (run/"stand.json").read_bytes()
    require(sha384(raw).hexdigest()==os.environ["ONB17_APPROVED_STAND_SHA384"],"unapproved stand")
    stand = json.loads(raw)
    check(stand, now)
    return stand


def publish(run, guest, profile, reference, now):
    policy, dep = check(load(run, now), now)
    approved = policy["profiles"][profile]
    measured = read(run/"measured-check.json")
    observed = measured["profiles"][profile]
    image = read(guest/"gen2/image-receipt.json")
    require(measured["status"]=="PASS" and observed["secure_boot_signature_verified"] is True and
            observed["disk_vhd_sha384"]==image["disk_vhd_sha384"]==dep["disks"][profile] and
            observed["authenticode_sha256"]==image["uki_pe_sha256"]==approved["uki_pe_sha256"] and
            sha256((run/"boot-db.der").read_bytes()).hexdigest()==approved["secure_boot_db_signer_sha256"] and
            observed["leaf_sha384"]==policy["control_leaf"] and observed["ca_sha384"]==policy["control_ca"],
            "VHD, UKI or Secure Boot mismatch")
    actual = json.loads(subprocess.check_output([
        "python3","-B",Path(__file__).resolve().parents[1]/"qualify-boot.py",
        "--platform-log",reference/"qualified-platform-event-log.bin",
        "--platform-log-sha256",policy["platform_log_sha256"],
        "--platform-db-certificate",reference/"qualified-platform-db.der",
        "--db-certificate",run/"boot-db.der","--unsigned-uki",guest/"build/kernel/bootx64.efi"]))
    require(actual==approved==read(guest/"boot-reference.json"),"independent PCR mismatch")
    dest = run/(profile+"-boot-reference.json")
    with tempfile.TemporaryDirectory(dir=run) as temp:
        path = Path(temp)/"reference"
        with path.open("xb") as out:
            out.write(json.dumps(approved,sort_keys=True).encode())
            out.flush()
            os.fsync(out.fileno())
        try:
            os.link(path,dest)
        except FileExistsError:
            require(read(dest)==approved,"stale published reference")


def verify_tls(pki, pins, required=None):
    ca = x509.load_pem_x509_certificate((pki/"ca.crt").read_bytes())
    require(ca.fingerprint(hashes.SHA256()).hex()==pins["ca_der_sha256"],"role CA")
    fingerprints = set()
    if required is not None:
        require(required <= set(pins["roles"]), "missing local TLS role")
        require(len({v["der_sha256"] for v in pins["roles"].values()}) == len(pins["roles"]),
                "duplicate TLS principal")
    for name, pin in pins["roles"].items():
        if required is not None and name not in required:
            continue
        path = pki/(name+".crt")
        leaf = x509.load_pem_x509_certificate(path.read_bytes())
        fp = leaf.fingerprint(hashes.SHA256()).hex()
        require(fp==pin["der_sha256"] and fp not in fingerprints,"TLS role substitution")
        fingerprints.add(fp)
        key = serialization.load_pem_private_key((pki/(name+".key")).read_bytes(),None)
        fmt = (serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
        require(key.public_key().public_bytes(*fmt)==leaf.public_key().public_bytes(*fmt),"TLS private key")
        subprocess.run(["openssl","verify","-CAfile",pki/"ca.crt","-purpose",
                        "sslserver" if pin["eku"]=="serverAuth" else "sslclient",
                        "-verify_hostname",pin["dns"],path],check=True,stdout=subprocess.DEVNULL)


def verify_render(args, cfg, keys):
    profile, job, gallery = cfg["profile"], cfg["job"], cfg["gallery"]
    selection = cfg.get("selection")
    preparation = read(args.inputs/"preparation.json")
    stand = load(args.inputs, time.time())
    policy, dep = stand["policy"],stand["deployment"]
    current = "fault" if profile=="fault" else "stock"
    require(keys==policy["keys"] and read(args.inputs/"pki-pins.json")==policy["tls"]
            and read(args.inputs/"maa-pins.json")==policy["maa"]
            and read(args.inputs/profile/"boot-reference.json")==policy["profiles"][current]
            and (dep["blob_scope"].lower()==("/subscriptions/"+cfg["subscription"]+"/resourcegroups/"+
                 cfg["journal"]["resource_group"]+"/providers/microsoft.storage/storageaccounts/"+
                 cfg["journal"]["storage_account"]+"/blobservices/default/containers").lower())
            and cfg["addresses"]==dep["addresses"] and cfg["journal"]["containers"]==dep["containers"]
            and all(dep["clients"][k]==v for k,v in cfg["clients"].items())
            and gallery==dep["gallery"][current] and cfg["signer_resource"]==dep["signer_resource"]
            and sha384((args.inputs/"relay/server.der").read_bytes()).hexdigest()==policy["control_leaf"]
            and sha384((args.inputs/"Milan.crl").read_bytes()).hexdigest()==policy["crl"]
            and sha384((args.inputs/"signer-ca.pem").read_bytes()).hexdigest()==policy["signer_ca"],
            "renderer differs from approved stand")
    if not args.collector_preflight:
        if getattr(args, "role", None):
            require(stand["jobs"] == ["accept-autonomy"] and "autonomous" in stand
                    and cfg["scenario"] in ("stock", *stand["autonomous"].get("scenarios", ()))
                    and re.fullmatch("aks-[a-f0-9]{28}",job), "foreign reservation")
        else:
            require(job in stand["jobs"] and JOBS[job]==(selection["name"],cfg["scenario"]), "foreign job")
        require(cfg["node_identity"]==dep["node"] and cfg["worker_sha384"]==policy["worker"]
                and selection["config_sha256"]==policy["config_sha256"]
                and selection["image"]==dep["loginServer"]+"/"+policy["images"]["encrypted-app"]
                and preparation["signature_artifact_sha256"]==policy["cosign"], "foreign attempt")
    if getattr(args, "role", None):
        from aks_config import ROLE_CERTS
        verify_tls(args.pki, policy["tls"], ROLE_CERTS[args.role])
    else:
        verify_tls(args.pki,policy["tls"])


if __name__ == "__main__":
    import sys
    run, guest, profile, reference = sys.argv[1:]
    publish(Path(run),Path(guest),profile,Path(reference),time.time())
