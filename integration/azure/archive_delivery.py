"""Register independently selected context and persist the guest's exact archive bytes."""
import base64
from contextlib import closing
import errno
import json
import os
import stat
import tempfile
from pathlib import Path
import re
import sys
import time

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "collector"))
from azure_verifier import PROFILE, context
from blob_journal import decision_request
from collector import CHALLENGE_LIMIT, PACK_LIMIT, TRUST_LIMIT, bounded, digest, encode, private_dir
from deliver import verify_receipt
from outbox import Outbox
from tls_api import Endpoint


def enrollment(intent, expected, verified):
    attempt = intent["statement"]["attempt_id"]
    if (verified["profile"] != PROFILE or verified["attempt_id"] != attempt
            or verified["claim"] != "exec_committed" or verified["status"] != "verified_exec"):
        raise ValueError("verifier returned a different attempt")
    return {"profile": PROFILE, "attempt_id": attempt, "signed_intent": intent,
            "expected": expected, "record_sha384": verified["record_sha384"]}


_LIMITS = {"pack": PACK_LIMIT, "trust": TRUST_LIMIT, "challenge": CHALLENGE_LIMIT}


def _sync(directory):
    fd = os.open(directory, os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def write_once(directory, name, raw):
    """Flush the complete original before making its name visible to the sender."""
    private_dir(directory)
    with tempfile.NamedTemporaryFile(dir=directory) as tmp:
        tmp.write(raw)
        tmp.flush()
        os.fsync(tmp.fileno())
        target = directory / name
        try:
            os.link(tmp.name, target)
        except FileExistsError:
            if (target.is_symlink() or not target.is_file() or target.stat().st_uid != os.geteuid()
                    or bounded(target, len(raw)) != raw):
                raise ValueError("different retained Azure evidence")
        _sync(directory)


def origin(config):
    path = Path(config["origin"])
    if (path.parent != Path(config["outbox"]).parent or path.name != config["publication"]["job"]
            or path.name + ".outbox" != Path(config["outbox"]).name or path.resolve() != path):
        raise ValueError("wrong Azure export origin")
    return path


def checkpoint(config, directory, pack, trust, challenge):
    if directory != origin(config):
        raise ValueError("unrelated Azure export")
    parts = dict(pack=pack, trust=trust, challenge=challenge)
    manifest = _manifest(config["publication"], parts)
    # The original pack is already durable. This marker is written only after
    # verifier replay and the live CRI check on the original job. The
    # registration service still requires independent issuer confirmation.
    write_once(directory, "archive-ready.json", encode(dict(manifest=manifest,
               trust=base64.b64encode(trust).decode(), challenge=base64.b64encode(challenge).decode())))


def recover_original(config):
    directory = origin(config)
    marker = directory/"archive-ready.json"
    if marker.is_symlink():
        raise ValueError("invalid Azure recovery marker")
    if not marker.exists():
        return None
    private_dir(directory)
    raw = bounded(marker, 2*(TRUST_LIMIT + CHALLENGE_LIMIT) + 4096)
    checkpoint = json.loads(raw)
    path = directory/"pack.json"
    if not stat.S_ISREG(path.lstat().st_mode) or path.stat().st_uid != os.geteuid():
        raise ValueError("invalid retained pack")
    parts = {k:base64.b64decode(checkpoint[k],validate=True) for k in ("trust","challenge")}
    parts["pack"] = bounded(path, PACK_LIMIT)
    if (encode(checkpoint) != raw or set(checkpoint) != {"trust","challenge","manifest"}
            or checkpoint["manifest"] != _manifest(config["publication"],parts)):
        raise ValueError("changed original Azure evidence")
    return publish(config, **parts)


def _manifest(scope, parts):
    pack = json.loads(parts["pack"])
    challenge = context(json.loads(parts["challenge"]))
    intent = challenge["signed_intent"]
    if (challenge["profile"] != PROFILE or pack["profile"] != PROFILE
            or pack["signed_intent"] != intent
            or intent["statement"]["selected_manifest_sha256"] != scope["manifest_sha256"]
            or digest(parts["trust"]) != scope["trust_sha384"]
            or any(not 0 < len(parts[k]) <= limit for k, limit in _LIMITS.items())):
        raise ValueError("foreign Azure submission")
    return {"scope": scope, "attempt_id": challenge["attempt_id"],
            "sha384": {k: digest(raw) for k, raw in parts.items()}}


def published_manifest(config):
    root = Path(config["outbox"])
    private_dir(root)
    directory = root / "published"
    try:
        directory.lstat()
    except FileNotFoundError:
        return None
    private_dir(directory)
    limits = {**_LIMITS, "manifest": 4096}
    if {p.name for p in directory.iterdir()} != {key + ".json" for key in limits}:
        raise ValueError("incomplete Azure submission")
    parts = {}
    for key, limit in limits.items():
        path = directory / (key + ".json")
        info = path.lstat()
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or info.st_nlink != 1:
            raise ValueError("invalid Azure submission file")
        parts[key] = bounded(path, limit)
    raw = parts.pop("manifest")
    manifest = _manifest(config["publication"], parts)
    if encode(manifest) != raw:
        raise ValueError("damaged Azure submission")
    return manifest


def publish(config, pack, trust, challenge):
    """Publish one complete submission per enrolled Pod. Never replace a different one."""
    folder = Path(config["outbox"])
    private_dir(folder)
    parts = {"pack": pack, "trust": trust, "challenge": challenge}
    expected = _manifest(config["publication"], parts)
    if published_manifest(config) is None:
        with tempfile.TemporaryDirectory(dir=folder, prefix=".publishing-") as temporary:
            pending = Path(temporary)
            for key, raw in {**parts, "manifest": encode(expected)}.items():
                with (pending / (key + ".json")).open("xb") as stream:
                    stream.write(raw)
                    stream.flush()
                    os.fsync(stream.fileno())
            _sync(pending)
            try:
                pending.rename(folder / "published")
            except OSError as error:
                if error.errno not in (errno.EEXIST, errno.ENOTEMPTY):
                    raise
    _sync(folder)
    if published_manifest(config) != expected:
        raise ValueError("different Azure submission already published")
    return expected["attempt_id"]


def collector_key(config):
    public = serialization.load_pem_public_key(bounded(Path(config["public_key"]), 4096))
    if not isinstance(public, Ed25519PublicKey):
        raise ValueError("invalid collector public key")
    return public


def check_receipt(receipt, public, pack, trust, challenge):
    """Reauthenticate a persisted ACK against the publication before use.

    The sender checked the actual verdict on submission. The reader checks it
    independently on replay. Offline recovery has only the signed verdict hash.
    """
    registered = context(json.loads(challenge))
    event_id = json.loads(pack)["execution"]["record"]["event_id"]
    verdict_hash = receipt["statement"]["verdict_sha384"]
    if (not re.fullmatch("[0-9a-f]{64}", event_id)
            or not re.fullmatch("[0-9a-f]{96}", verdict_hash)
            or type(receipt["statement"]["version"]) is not int):
        raise ValueError("invalid Azure archive receipt")
    verify_receipt(receipt, public, {
        "version": 1, "purpose": "execution-proof.collector.receipt",
        "attempt_id": registered["attempt_id"], "event_id": event_id,
        "record_sha384": registered["record_sha384"], "pack_sha384": digest(pack),
        "trust_sha384": digest(trust), "challenge_sha384": digest(challenge),
        "verdict_sha384": verdict_hash,
    })


def check_committed(config, manifest, raw):
    if not isinstance(raw, bytes) or not 0 < len(raw) <= 8192:
        raise ValueError("invalid persisted receipt size")
    receipt = json.loads(raw)
    root = Path(config["outbox"]) / "published"
    parts = {k: bounded(root / (k + ".json"), limit) for k, limit in _LIMITS.items()}
    if encode(receipt) != raw or _manifest(config["publication"], parts) != manifest:
        raise ValueError("persisted archive differs")
    check_receipt(receipt, collector_key(config), **parts)


def recover(config, queue):
    """The sender can complete a publication even if the controller exited before enqueue."""
    manifest = published_manifest(config)
    if manifest is None and "origin" in config and recover_original(config):
        manifest = published_manifest(config)
    if manifest is None:
        return None
    folder = Path(config["outbox"])
    if queue.path.parent != folder:
        raise ValueError("different Azure outbox")
    _sync(folder)
    attempt = queue.enqueue(folder / "published")
    if attempt != manifest["attempt_id"]:
        raise ValueError("wrong Azure archive attempt")
    with closing(queue.connect()) as db:
        rows = db.execute("SELECT attempt,pack_hash,trust_hash,challenge_hash,pack,trust,challenge,ack "
                          "FROM deliveries LIMIT 2").fetchall()
    hashes = tuple(manifest["sha384"][name] for name in ("pack", "trust", "challenge"))
    if len(rows) != 1 or rows[0][:4] != (attempt, *hashes):
        raise ValueError("foreign Azure outbox entry")
    if rows[0][7] is None and tuple(digest(raw) for raw in rows[0][4:7]) != hashes:
        raise ValueError("damaged Azure outbox entry")
    if rows[0][7] is not None:
        if rows[0][4:7] != (None, None, None):
            raise ValueError("incomplete Azure outbox commit")
        check_committed(config, manifest, rows[0][7])
    return attempt


def deliver_archive(config, directory, trust, registered, control):
    attempt = registered["attempt_id"]
    trust, challenge = encode(trust), encode(registered)
    pack = bounded(directory / "pack.json", PACK_LIMIT)
    folder = Path(config["outbox"])
    folder.mkdir(mode=0o700, exist_ok=True)
    queue = Outbox(folder)
    if "publication" in config:
        if "origin" in config:
            checkpoint(config, directory, pack, trust, challenge)
        if publish(config, pack, trust, challenge) != attempt or recover(config, queue) != attempt:
            raise ValueError("different published Azure attempt")
    else:
        # Keep the Authority's bootstrap challenge beside the legacy replay inputs.
        bundle = directory / "archive"
        bundle.mkdir(mode=0o700, exist_ok=True)
        (bundle / "pack.json").write_bytes(pack)
        (bundle / "trust.json").write_bytes(trust)
        (bundle / "challenge.json").write_bytes(challenge)
        queue.enqueue(bundle)
    # A separate sender may keep retrying the durable outbox after the controller exits.
    public = collector_key(config)
    sender = Endpoint(Path(config["sender_tls"])) if "sender_tls" in config else None
    if "registrar_tls" in config:
        register_context(config["registrar_tls"], attempt, trust, challenge)
    expected = {"attempt_id": attempt, "pack_sha384": digest(pack)}
    deadline = time.monotonic() + config["timeout_seconds"]
    while time.monotonic() < deadline:
        control.send({"request_archive_status": True})
        if control.receive("archive-pending") != {"attempt_id": attempt}:
            raise ValueError("different pending guest attempt")
        if sender is not None:
            queue.flush(sender, public)
        receipt = queue.status(attempt)["receipt"]
        if receipt is not None:
            check_receipt(receipt, public, pack, trust, challenge)
            if config.get("publication", {}).get("job", "").startswith("aks-"):
                confirmation = control.confirm_archive(receipt, deadline)
            else:
                control.send({"archive_receipt": receipt})
                confirmation = control.receive("archive-acknowledged")
            if confirmation != expected:
                raise ValueError("guest did not confirm the submitted bytes")
            return {"receipt": receipt, "guest": expected}
        time.sleep(0.25)
    raise TimeoutError("guest archive acknowledgement deadline")


def register_context(endpoint, attempt, trust, challenge):
    payload = {key: base64.b64encode(raw).decode("ascii") for key, raw in
               (("trust", trust), ("challenge", challenge))}
    with closing(Endpoint(Path(endpoint)).connection()) as conn:
        conn.request("PUT", "/v1/attempts/" + attempt + "/context", encode(payload))
        response = conn.getresponse()
        if response.status != 200:
            raise ValueError(f"collector registration returned HTTP {response.status}")


def authority_call(endpoint, action, arguments):
    values = [arg if i == 0 and action != "begin" else json.loads(Path(arg).read_bytes())
              for i, arg in enumerate(arguments)]
    return authority_values(endpoint, action, values)


def authority_values(endpoint, action, values):
    response, wire = decision_request(Endpoint(Path(endpoint)), "POST", "/v1/" + action, encode(values), 2 << 20)
    if response.status != 200:
        raise ValueError(f"remote Authority decision HTTP {response.status}")
    return json.loads(wire)
