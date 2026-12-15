"""Serve the collector with independently retained per-attempt Azure Blob decisions."""
import argparse
import json
import os
import subprocess
from pathlib import Path
import sys
import tempfile

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from blob_journal import BlobJournal
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "collector"))
from azure_verifier import AzureVerifier, PROFILE
from collector import Conflict, Store, attempt_for, bounded, digest, encode
from tls_api import service


class JournalStore:
    def __init__(self, journal, scratch):
        self.journal = journal
        self.scratch = scratch

    def put(self, slot, value):
        self.journal.request(slot, value)
        winner = self.journal.request(slot)
        if winner is None:
            raise OSError("archive write unconfirmed")
        return winner

    def fixed(self, slot, value):
        if self.put(slot, value) != value:
            raise Conflict("different value already enrolled")

    def bind_signer(self, signer):
        public = signer.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        self.fixed("collector-key", public)

    def register(self, trust, challenge):
        from base64 import b64encode
        attempt = attempt_for(trust, challenge)
        if json.loads(challenge).get("profile") != PROFILE:
            raise ValueError("expected an Azure SNP registration")
        # Apply all checks enforced by the shared collector before registering.
        with tempfile.TemporaryDirectory(dir=self.scratch) as tmp:
            Store(Path(tmp)).register(trust, challenge)
        self.fixed(digest(attempt.encode()) + "/registration",
                   encode([b64encode(raw).decode("ascii") for raw in (trust, challenge)]))
        return attempt

    def restore(self, attempt, tmp):
        from base64 import b64decode
        prefix = digest(attempt.encode()) + "/"
        reg = self.journal.request(prefix + "registration")
        if reg is None:
            return None
        store = Store(tmp)
        trust, challenge = (b64decode(v, validate=True) for v in json.loads(reg))
        if store.register(trust, challenge) != attempt:
            raise Conflict("archived registration belongs to a different attempt")
        # The original archive key also fences a definitive export loss. One
        # conditional Blob write chooses between two complete SQLite snapshots.
        decision = self.journal.request(prefix + "archive")
        if decision is not None:
            store.path.write_bytes(decision)
            if store.fetch(attempt, "trust") != trust or store.fetch(attempt, "challenge") != challenge:
                raise Conflict("archive differs from retained registration")
        else:
            # Older deployments recorded transient outages in a separate slot.
            # Only a confirmed loss is a terminal result.
            loss = self.journal.request(prefix + "loss")
            if loss is not None and json.loads(loss) == "export_lost":
                store.mark_missing(attempt, "export_lost")
        return store

    def submit(self, attempt, pack, verify, signer):
        with tempfile.TemporaryDirectory(dir=self.scratch) as tmp:
            store = self.restore(attempt, Path(tmp))
            if store is None:
                raise KeyError(attempt)
            if json.loads(store.fetch(attempt, None))["delivery"] == "unproven":
                raise Conflict("export was already declared lost")
            # The shared collector signs only after its offline verifier accepts.
            acknowledged = store.submit(attempt, pack, verify, signer)
            slot = digest(attempt.encode()) + "/archive"
            chosen = self.put(slot, store.path.read_bytes())
            store.path.write_bytes(chosen)
            if store.fetch(attempt, "pack") != pack or store.fetch(attempt, "receipt") != acknowledged:
                raise Conflict("another archive owns this attempt")
            return acknowledged

    def fetch(self, attempt, field):
        with tempfile.TemporaryDirectory(dir=self.scratch) as tmp:
            store = self.restore(attempt, Path(tmp))
            return store.fetch(attempt, field) if store else None

    def mark_missing(self, attempt, reason=None):
        if reason != "export_lost":
            raise ValueError("a transient outage must remain pending")
        with tempfile.TemporaryDirectory(dir=self.scratch) as tmp:
            store = self.restore(attempt, Path(tmp))
            if not store:
                raise Conflict("unknown attempt")
            if json.loads(store.fetch(attempt, None))["delivery"] == "unproven":
                return
            store.mark_missing(attempt, reason)
            slot = digest(attempt.encode()) + "/archive"
            chosen = self.put(slot, store.path.read_bytes())
            store.path.write_bytes(chosen)
            if json.loads(store.fetch(attempt, None)) != {
                    "attempt_id": attempt, "delivery": "unproven", "reason": reason}:
                raise Conflict("archive won the final decision")


class AgentSigner:
    def __init__(self, descriptor, binary):
        self.descriptor, self.binary = Path(descriptor), binary
        cfg = json.loads(bounded(self.descriptor, 4096))
        self.public = Ed25519PublicKey.from_public_bytes(bytes(cfg["public_key"]))

    def public_key(self):
        return self.public

    def sign(self, data):
        result = subprocess.run([self.binary, "collector", self.descriptor], input=data,
                                capture_output=True, timeout=10)
        if result.returncode or len(result.stdout) != 64:
            raise OSError("collector signing agent unavailable")
        self.public.verify(result.stdout, data)
        return result.stdout


def load_signer(config):
    if "signing_agent" in config:
        if "key" in config:
            raise ValueError("select one collector signing backend")
        return AgentSigner(config["signing_agent"], config["signing_binary"])
    key = Path(config["key"])
    if key.stat().st_uid != os.geteuid() or key.stat().st_mode & 0o077:
        raise ValueError("collector key must be private and owned by the service user")
    signer = serialization.load_pem_private_key(bounded(key, 4096), password=None)
    if not isinstance(signer, Ed25519PrivateKey):
        raise ValueError("expected an Ed25519 signing key")
    return signer


def listener(config, journal, signer, *, sidecar=False):
    store = JournalStore(journal, config["scratch"])
    store.bind_signer(signer)
    engine = AzureVerifier
    if sidecar:
        from aks_replay import ArchiveVerifier
        engine = ArchiveVerifier
    verify = engine(*(Path(config[k]) for k in ("runtime", "manifest", "policy")))
    return service(config["tls"], store, signer, verify)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("config", type=Path)
    config = json.loads(parser.parse_args().config.read_bytes())
    os.umask(0o077)
    signer = load_signer(config)
    with listener(config, BlobJournal(config, "collector-v1", 24 << 20), signer) as server:
        server.serve_forever()


if __name__ == "__main__":
    main()
