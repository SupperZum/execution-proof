"""Prepare the AKS renderer from independent public readbacks. No network access."""
import argparse
import json
from pathlib import Path
import re
import shutil
import sys
import time

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from aks_guard import observed
from qualification.stand import check, load, JOBS, require


def read(path):
    return json.loads(path.read_bytes())


def prepare(run, guest, destination, job, evidence, scenario, *, clock=time.time):
    # The collector preflight precedes controller provisioning and the CAA Gallery audit.
    now = clock()
    stand = load(run, now)
    policy, dep = check(stand, now)
    if evidence:
        require(job in stand["jobs"] and JOBS[job][1]==scenario, "unauthorized job")
    pins = read(run / "gallery-pins.json") if evidence else None
    group = read(run / "resource-group.json")
    subscription = group["id"].split("/")[2]
    require(group["id"].lower()==dep["scope"].lower()==
            f"/subscriptions/{subscription}/resourcegroups/{group['name']}".lower(), "foreign scope")
    current = "fault" if scenario=="post-pull-eperm" else "stock"
    profile = "fault" if current=="fault" else "aks"
    gallery = (run / f"gallery-{current}-version.txt").read_text().strip()
    require(gallery==dep["gallery"][current], "foreign Gallery")
    approved = {"aks" if k=="stock" else k:v for k,v in dep["gallery"].items()}
    require(read(guest/"boot-reference.json")==policy["profiles"][current], "unapproved guest")
    if evidence:
        require(pins["scope"].lower()==dep["scope"].lower() and pins["active_profile"]==current and
                set(pins["assignments"])==set(dep["gallery"]) and pins["client"]==dep["caa_client"] and
                pins["object"]==dep["caa_object"] and pins["outside"]==dep["outside"] and
                not pins["outside"].lower().startswith(dep["scope"].lower()+"/"), "Gallery principal")
        for key, version in dep["gallery"].items():
            grant = pins["assignments"][key]
            prefix = version.lower().rsplit("/versions/",1)[0]+"/providers/microsoft.authorization/roleassignments/"
            require(pins[key]==version and grant["id"].lower().startswith(prefix) and
                    grant["principal"]==pins["object"] and grant["role"].lower()=="cf7c76d2-98a3-4358-a134-615aa78bf44d",
                    "unapproved Gallery grant")
    if read(guest / "boot-reference.json") != read(run / (
            "fault-boot-reference.json" if profile == "fault" else "stock-boot-reference.json")):
        raise ValueError("guest boot differs from qualified profile")
    retention = read(run / "retention-collector.json")
    for writer, name in dep["containers"].items():
        item = read(run / f"retention-{writer}.json")
        require(item["name"]==name and item["id"].lower()==(dep["blob_scope"]+"/"+name).lower()
                and item["state"]=="Locked" and item["days"]>=1, "unverified journal")
    path = retention["id"].split("/")
    if path[2] != subscription or path[-1] != retention["name"]:
        raise ValueError("unbound storage readback")
    clients = {role: read(run / (host + "-entra.json"))["client"] for role, host in (
        ("authority", "authority"), ("pod-issuer", "tenant"), ("verifier", "verifier"),
        ("collector", "collector"))}
    if evidence:
        clients["controller"] = read(run / "controller-entra.json")["client"]
    require(all(dep["clients"][k]==v for k,v in clients.items()),"role identity substitution")
    if len(set(clients.values())) != len(clients):
        raise ValueError("role identities overlap")
    addresses = dep["addresses"]
    require(read(run/"maa-pins.json")==policy["maa"] and
            read(run/"role-pki-public.json")==policy["tls"], "trust roots")
    cfg = dict(job=job, subscription=subscription, resource_group=group["name"], profile=profile,
               scenario=scenario, approved_gallery=approved, gallery=gallery, addresses=addresses, clients=clients,
               journal=dict(resource_group=path[4], storage_account=path[8], containers=dep["containers"]),
               signer_resource="api://" + read(run / "signer-audience-app.json")["appId"])
    require(cfg["signer_resource"]==dep["signer_resource"], "wrong signer audience")
    if evidence:
        pod = read(evidence / "pod-gated.json")
        binding = read(evidence / "arm-binding.json")
        observed(binding, clock())
        node, = read(run / "prove-node.json")
        registry = read(run / "registry.json")
        repository = registry["loginServer"] + "/acceptance/encrypted-app"
        oci = read(run / "private-oci-readback.json")
        require(registry["loginServer"]==dep["loginServer"] and registry["id"].lower()==dep["registry_id"].lower()
                and oci["images"]=={key:dep["loginServer"]+"/"+ref for key,ref in policy["images"].items()}
                and pins["image"]==oci["images"]["aks-caa"] and node==dep["node"], "ACR or node identity")
        app, = pod["spec"]["containers"]
        image = app["image"]
        meta = pod["metadata"]
        manifest = read(guest / "gcp-snp-role.json")["encrypted"]["release"]["manifest_sha256"]
        if (registry["state"] != "Succeeded" or oci["status"] != "PASS" or
                image != oci["images"]["encrypted-app"] or image != repository + "@sha256:" + manifest
                or meta["uid"] != binding["pod_uid"] or meta["namespace"] != "onb17-proof"
                or meta["name"] != JOBS[job][0] or app["name"] != "app"
                or binding["state"] != "Succeeded" or binding["region"] != "eastus"
                or not re.fullmatch("[0-9a-f]{64}", binding["sandbox"])
                or binding["resource_id"].lower() != dep["scope"].lower()+"/providers/microsoft.compute/virtualmachines/podvm-" + meta["name"] + "-" + binding["sandbox"][:8]):
            raise ValueError("Pod, registry and ARM readbacks disagree")
        signature = read(guest / "preparation.json")["signature_artifact_sha256"]
        live = read(run / "registry-live-readback.json")
        seen = {r["sha256"] for r in live["objects"] if r["kind"] == "manifests" and r["http"] == 200}
        require(signature==policy["cosign"] and live["tls"]=="TLSv1.3" and
                len(live["objects"])==6 and all(r["http"]==200 for r in live["objects"]) and
                {r["sha256"] for r in live["objects"]}==set(policy["registry_objects"]), "registry closure")
        if live["status"] != "PASS" or not {manifest, signature} <= seen:
            raise ValueError("missing pinned manifest or Cosign artifact")
        cfg.update(initial_observation={k: binding[k] for k in ("observed_at", "stop_epoch", "resource_id", "vm_id",
                                                               "sandbox", "pod_uid", "private_ip", "region")},
                   approved_acr_repository=repository, approved_cosign_artifact_sha256=signature,
                   worker_sha384=(run / "authority-worker.sha384").read_text().strip(),
                   node=node["name"], node_identity=node, private_ip=binding["private_ip"],
                   vm={k: binding[k] for k in ("resource_id", "vm_id")},
                   selection=dict(name=meta["name"], namespace=meta["namespace"], uid=meta["uid"],
                                  container_name=app["name"], manifest_sha256=manifest, image=image,
                                  config_sha256=policy["config_sha256"], sandbox_id=binding["sandbox"]))
    elif job != "accept-preflight" or scenario != "stock":
        raise ValueError("missing Pod readback")
    target = destination / profile
    target.mkdir(parents=True)
    shutil.copyfile(run/"stand.json",destination/"stand.json")
    for name in ("config.json", "boot-reference.json", "gcp-snp-role.json"):
        shutil.copyfile(guest / name, target / name.removeprefix("gcp-"))
    shutil.copyfile(guest / "preparation.json", destination / "preparation.json")
    (destination / "enrollment.json").write_text(json.dumps(cfg, indent=2))
    return cfg


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for key in ("run", "guest", "destination"):
        parser.add_argument(key, type=Path)
    parser.add_argument("job")
    parser.add_argument("--evidence", type=Path)
    parser.add_argument("--scenario", choices=("stock", "post-pull-eperm", "kbs-denial"), default="stock")
    args = parser.parse_args()
    prepare(args.run, args.guest, args.destination, args.job, args.evidence, args.scenario)
