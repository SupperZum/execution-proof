"""Read the immutable Azure archive using only an auditor's mTLS credentials."""
from contextlib import closing
import json
import os
from pathlib import Path
import re
import ssl
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "collector"))
from collector import CHALLENGE_LIMIT, PACK_LIMIT, TRUST_LIMIT, bounded, digest, encode
from tls_api import Endpoint
from verify_download import verify

LIMITS = dict(pack=PACK_LIMIT, trust=TRUST_LIMIT, challenge=CHALLENGE_LIMIT, verdict=8192, receipt=8192)


def download(endpoint, attempt, out):
    if not re.fullmatch("az-[a-z0-9-]{1,77}", attempt):
        raise ValueError("invalid attempt")
    client = Endpoint(endpoint)
    client.context.minimum_version = ssl.TLSVersion.TLSv1_3
    with tempfile.TemporaryDirectory(dir=out.parent) as temp:
        for name, limit in LIMITS.items():
            with closing(client.connection()) as connection:
                connection.timeout = 15
                connection.request("GET", f"/v1/attempts/{attempt}/{name}")
                response = connection.getresponse()
                raw = response.read(limit + 1)
                if response.status != 200 or not 0 < len(raw) <= limit:
                    raise ValueError(f"reader {name} HTTP {response.status}")
                (Path(temp) / (name + ".json")).write_bytes(raw)
        if out.exists():
            raise FileExistsError(out)
        Path(temp).rename(out)


def replay(out, inputs, runtime, manifest, pins, attempt, ack):
    # Pins and original inputs come from the auditor, not the downloaded bundle.
    if digest(manifest.read_bytes()) != pins["runtime_manifest_sha384"]:
        raise ValueError("untrusted runtime manifest")
    for name in ("policy.json", "trust.json", "challenge.json", "collector.pem"):
        if digest((inputs / name).read_bytes()) != pins[name]:
            raise ValueError("independent input differs: " + name)
    receipt = bounded(out / "receipt.json", 8192)
    if (receipt != encode(ack["receipt"]) or ack["guest"] != {
            "attempt_id":attempt, "pack_sha384":digest(bounded(out / "pack.json", PACK_LIMIT))}):
        raise ValueError("guest did not confirm this archive")
    result = verify(out, runtime, manifest, inputs / "trust.json", inputs / "challenge.json",
                    inputs / "collector.pem", azure_policy=inputs / "policy.json")
    if result["attempt_id"] != attempt:
        raise ValueError("wrong archive attempt")
    return result


def verify_pod(out, inputs, runtime, manifest, pins, attempt, ack, confirmed, retirement):
    from pod_binding import check, confirm
    b, evidence = confirmed["binding"], confirmed["readback"]
    job, selected = pins["job"], pins["selection"]
    vm, scope = b["caa"], b["pod"]
    if (digest(encode(confirmed))!=pins["confirmed"] or digest(encode(ack))!=pins["guest"]
            or digest(encode(retirement))!=pins["retirement"]):
        raise ValueError("changed reader evidence")
    registration = json.loads((inputs / "challenge.json").read_bytes())
    trust = json.loads((inputs / "trust.json").read_bytes())
    validity = confirmed["intent"]["statement"]["validity"]
    when = evidence["observed_at_unix"]
    if (confirmed["intent"] != registration["signed_intent"] or b["attempt_id"] != attempt
            or b["job_id"] != job or evidence["node"] != pins["node_identity"]
            or registration["expected"]["container_id"] != vm["container_id"]
            or trust["hardware"]["vm"] != pins["vm"] or evidence["arm"]["vm"] != pins["vm"]
            or any(trust["hardware"][k] != v for k,v in pins["boot"].items())
            or not validity["not_before"] <= when < validity["expires"]
            or retirement["status"] != "PASS" or not retirement["pod_and_peerpod_absent"]
            or any(retirement[k][0] != 404 for k in ("vm_get","disk_get","nic_get"))
            or retirement["uid"] != scope["uid"] or retirement["vm_id"].lower() != vm["vm_id"]
            or retirement["vm"].lower() != vm["resource_id"]):
        raise ValueError("independent AKS context differs")
    confirm(b, selected, evidence["pod"], evidence, evidence["arm"], when)
    result = replay(out, inputs, runtime, manifest, pins, attempt, ack)
    check(b, selected, evidence["pod"], evidence["sandbox"], evidence["container"], evidence["listed"],
          evidence["arm"], json.loads((out / "pack.json").read_bytes()), result, when)
    return dict(result, uid=scope["uid"], manifest=scope["manifest_sha256"], vm_id=vm["vm_id"],
                ack="confirmed", tee="Azure SNP")


if __name__ == "__main__":
    os.umask(0o077)
    import argparse
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("attempt")
    for key in ("archive","inputs","runtime","manifest","pins","ack","confirmed","retirement"):
        cli.add_argument(key,type=Path)
    cli.add_argument("--endpoint", type=Path)
    args = cli.parse_args()
    if args.endpoint:
        download(args.endpoint,args.attempt,args.archive)
    def read(path):
        return json.loads(path.read_bytes())
    print(json.dumps(verify_pod(args.archive,args.inputs,args.runtime,args.manifest,read(args.pins),
                               args.attempt, read(args.ack), read(args.confirmed), read(args.retirement))))
