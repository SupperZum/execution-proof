"""Replay an independently enrolled encrypted attempt through the collector after restart."""
import argparse
from contextlib import closing, contextmanager
import json
from pathlib import Path
import sqlite3
import subprocess
import tempfile
import threading

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from archive_delivery import enrollment
from azure_verifier import AzureVerifier, CLI, WORKER
from collector import Store, digest, encode, Rejected
from deliver import submit, verify_receipt
from outbox import Outbox
from test_tls_api import issue
from tls_api import Endpoint, service
from verify_download import verify_archive
from cryptography.hazmat.primitives import hashes


@contextmanager
def listen(options, state, signer, verifier):
    store = Store(state)
    store.bind_signer(signer)
    server = service(options, store, signer, verifier)
    worker = threading.Thread(target=server.serve_forever)
    worker.start()
    try:
        yield server.server_port
    finally:
        server.shutdown()
        worker.join()
        server.server_close()


def check(args, tmp):
    attempt_dir = args.attempt
    from registration_service import server as registration_server
    pack = (attempt_dir / "pack.json").read_bytes()
    intent = json.loads((attempt_dir / "intent.json").read_bytes())
    expected = json.loads((attempt_dir / "expected-exec.json").read_bytes())
    config = json.loads(args.trust.read_bytes())
    worker = args.runtime / WORKER
    policy = json.loads(encode(config["trust"]))
    del policy["hardware"]["vm"]
    (tmp / "policy").write_bytes(encode(policy))
    verify = AzureVerifier(args.runtime, args.manifest, tmp / "policy")
    config["worker_sha384"] = verify.worker_hash
    config["worker_path"] = str(worker.resolve())
    (tmp / "config").write_bytes(encode(config))
    actual = json.loads(subprocess.check_output([args.runtime / CLI, "replay-archive", tmp / "config",
        attempt_dir / "intent.json", attempt_dir / "expected-exec.json", attempt_dir / "pack.json"]))
    assert actual["event_id"] == json.loads((attempt_dir / "verdict.json").read_bytes())["event_id"]
    registered = enrollment(intent, expected, actual)
    attempt = registered["attempt_id"]
    trust, challenge = encode(config["trust"]), encode(registered)
    assert verify(pack, trust, challenge) == actual
    invalid = json.loads(pack)
    invalid["execution"]["record_signature"] = "00" * 64
    try:
        verify(encode(invalid), trust, challenge)
    except Rejected:
        pass
    else:
        raise ValueError("invalid execution signature accepted")

    state, spool, bundle, download = (tmp / x for x in ("state", "spool", "bundle", "download"))
    for directory in (state, spool, bundle, download):
        directory.mkdir(mode=0o700)
    for name, raw in (("pack", pack), ("trust", trust), ("challenge", challenge)):
        (bundle / (name + ".json")).write_bytes(raw)
    signer = Ed25519PrivateKey.generate()
    pub = signer.public_key()
    (tmp / "public.pem").write_bytes(pub.public_bytes(serialization.Encoding.PEM,
                                                      serialization.PublicFormat.SubjectPublicKeyInfo))
    ca = issue(tmp, "ca")
    issue(tmp, "server", ca)
    grants = {}
    for role in ("registrar", "sender", "reader"):
        cert, _ = issue(tmp, role, ca)
        grants[cert.fingerprint(hashes.SHA256()).hex()] = {"roles": [role], "attempts": [attempt]}
    server = tmp / "server.json"
    server.write_bytes(encode(dict(cert=str(tmp / "server.crt"), key=str(tmp / "server.key"),
        client_ca=str(tmp / "ca.crt"), clients=grants, host="127.0.0.1", port=0)))

    def client(role, port):
        path = tmp / (role + ".json")
        path.write_bytes(encode(dict(url=f"https://127.0.0.1:{port}", ca=str(tmp / "ca.crt"),
            cert=str(tmp / (role + ".crt")), key=str(tmp / (role + ".key")))))
        return Endpoint(path)

    queue = Outbox(spool)
    assert queue.enqueue(bundle) == attempt
    with listen(server, state, signer, verify) as port:
        client("registrar", port)
        signer_cert = next(pin for pin, rights in grants.items() if rights["roles"] == ["sender"])
        registration = dict(trust=str(bundle / "trust.json"), intent=str(attempt_dir / "intent.json"),
                            expected=str(attempt_dir / "expected-exec.json"), registrar_tls=str(tmp / "registrar.json"),
                            runtime=str(args.runtime), manifest=str(args.manifest), policy=str(tmp / "policy"),
                            cert=str(tmp / "server.crt"), tls_key=str(tmp / "server.key"), client_ca=str(tmp / "ca.crt"),
                            sender_sha256=signer_cert, host="127.0.0.1", port=0)
        with registration_server(registration) as listener:
            thread = threading.Thread(target=listener.serve_forever)
            thread.start()
            try:
                for role, status in (("reader", 403), ("sender", 204)):
                    with closing(client(role, listener.server_port).connection()) as connection:
                        connection.request("PUT", f"/v1/attempts/{attempt}/pack", pack)
                        assert connection.getresponse().status == status
            finally:
                listener.shutdown()
                thread.join()
        sender = client("sender", port)
        receipt = submit(pack, trust, challenge, sender, pub)
    # Model loss after collector commit and before the producer's transaction.
    assert queue.flush(sender, pub) == 1
    with listen(server, state, signer, verify) as port:
        client("registrar", port)
        client("sender", port)
        with registration_server(registration) as restarted:
            thread = threading.Thread(target=restarted.serve_forever)
            thread.start()
            try:
                sender_tls = json.loads((tmp / "sender.json").read_bytes())
                sender_tls["url"] = f"https://127.0.0.1:{restarted.server_port}"
                (tmp / "verifier-client.json").write_bytes(encode(sender_tls))
                (tmp / "sender-config.json").write_bytes(encode(dict(
                    outbox=str(spool), verifier_tls=str(tmp / "verifier-client.json"),
                    sender_tls=str(tmp / "sender.json"), public_key=str(tmp / "public.pem"))))
                import sys
                subprocess.run([sys.executable, "-B", str(Path(__file__).with_name("archive-sender.py")),
                                str(tmp / "sender-config.json"), "--once"], check=True, timeout=90)
            finally:
                restarted.shutdown()
                thread.join()
        assert Outbox(spool).status(attempt)["receipt"] == receipt
        for name in ("pack", "trust", "challenge", "verdict", "receipt"):
            with closing(client("reader", port).connection()) as conn:
                conn.request("GET", f"/v1/attempts/{attempt}/{name}")
                response = conn.getresponse()
                assert response.status == 200
                (download / (name + ".json")).write_bytes(response.read())
    with closing(sqlite3.connect(state / "collector.sqlite")) as db:
        assert db.execute("SELECT COUNT(*) FROM attempts WHERE pack=?", (pack,)).fetchone() == (1,)
    reader = AzureVerifier(args.runtime, args.manifest, tmp / "policy")
    verify_archive(download, bundle / "trust.json", bundle / "challenge.json", tmp / "public.pem", reader)
    try:
        verify_receipt(receipt, Ed25519PrivateKey.generate().public_key(), receipt["statement"])
    except InvalidSignature:
        pass
    else:
        raise ValueError("foreign ACK accepted")
    from journal_collector import JournalStore
    from test_authority_service import ImmutableObjects
    from collector import Conflict
    journal = ImmutableObjects()
    archived = JournalStore(journal, tmp)
    archived.bind_signer(signer)
    assert archived.register(trust, challenge) == attempt
    # Read an old provisional outage marker as pending across upgrades.
    journal.request(digest(attempt.encode()) + "/loss", encode("sender_offline"))
    assert json.loads(archived.fetch(attempt, None))["delivery"] == "pending"
    assert archived.submit(attempt, pack, verify, signer) == encode(receipt)
    recovered = JournalStore(journal, tmp)
    recovered.bind_signer(signer)
    assert recovered.submit(attempt, pack, verify, signer) == encode(receipt)
    assert recovered.fetch(attempt, "pack") == pack
    try:
        recovered.bind_signer(Ed25519PrivateKey.generate())
    except Conflict:
        pass
    else:
        raise ValueError("different collector key accepted after restart")
    assert len(journal.slots) == 4
    print(json.dumps({"status": "PASS", "remote_registrar": True, "recovered_sender_cli": True,
                      "simulated_immutable_slots": len(journal.slots), "attempt_id": attempt, "event_id": actual["event_id"],
                      "archive_rows": 1, "pack_sha384": digest(pack)}))


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("archive checks require Python assertions")
    parser = argparse.ArgumentParser(description=__doc__)
    for arg in ("runtime", "manifest", "trust", "attempt"):
        parser.add_argument("--" + arg, type=Path, required=True)
    with tempfile.TemporaryDirectory() as tmp:
        check(parser.parse_args(), Path(tmp))
