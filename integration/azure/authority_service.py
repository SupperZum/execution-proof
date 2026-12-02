"""Run the encrypted Azure Authority for one independently registered tenant intent."""
import argparse
import base64
from hashlib import sha256, sha384
from http.server import BaseHTTPRequestHandler
import json
import os
from pathlib import Path
import sys
import re
import sqlite3
import ssl
import subprocess
import tempfile
import time

from blob_journal import BlobJournal

ACTIONS = ("begin", "issue-launch", "authorize-key-release", "admit", "accept-encrypted")
LIMIT = 8 << 20


def encode(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()


class Conflict(Exception):
    pass


class Authority:
    def __init__(self, config, journal=None):
        self.config = config
        if config.get("require_agent_signing"):
            keys = Path(config["launch_work"]) / "keys"
            if not str(config["key"]).endswith(".agent.json") or not Path(config["key"]).is_file():
                raise ValueError("Authority requires an enrolled signing agent")
            for name in ("authority", "policy"):
                if not (keys / (name + ".agent.json")).is_file() or (keys / (name + ".pk8")).exists():
                    raise ValueError("launch service requires isolated signing agents")
        self.policy = Path(config["policy"]).read_bytes()
        self.pod = None
        self.intent = None
        self.journal = journal
        if config.get("tenant_issuer_tls"):
            if config.get("intent"):
                raise ValueError("select one source of tenant enrollment")
        else:
            self.bind_intent(json.loads(Path(config["intent"]).read_bytes()))

    def bind_intent(self, intent):
        statement = intent["statement"]
        # An immutable slot belongs to the logical attempt across VM incarnations.
        scope = sha384(encode([statement[k] for k in ("authority", "tenant", "attempt_id")])).hexdigest()
        if self.journal is None:
            self.journal = BlobJournal(self.config, scope, LIMIT)
        self.intent = intent

    def load_enrollment(self):
        if self.intent is None:
            from pod_issuer import remote
            entry = remote(self.config["tenant_issuer_tls"])
            intent, pod = entry["intent"], entry["binding"]
            if intent["statement"]["attempt_id"] != pod["attempt_id"]:
                raise Conflict("issuer returned conflicting identities")
            self.bind_intent(intent)
            self.pod = pod

    def execute(self, action, inputs):
        self.load_enrollment()
        sizes = {"begin": [16384], "issue-launch": [], "admit": [256], "authorize-key-release": [256, 1 << 20],
                 "accept-encrypted": [256, 1 << 20, 16384]}
        if (action not in sizes or not isinstance(inputs, list) or len(inputs) != len(sizes[action])
                or any(len(encode(v)) > n for v, n in zip(inputs, sizes[action]))):
            raise ValueError("invalid Authority operation")
        if action == "begin" and inputs[0] != self.intent:
            raise Conflict("intent differs from enrollment")
        operation = sha384(encode([sha384(self.policy).hexdigest(), self.intent, action, inputs])).hexdigest()
        committed = self.journal.request(action)
        if committed is None:
            step = ACTIONS.index(action)
            prior = self.journal.request(ACTIONS[step - 1]) if step else None
            if step and prior is None:
                raise Conflict("previous Authority decision is missing")
            parent = json.loads(prior) if prior else None
            if parent and (parent["intent"] != self.intent or parent["policy"] != sha384(self.policy).hexdigest()):
                raise Conflict("previous Authority enrollment differs")
            response, database = self.transition(action, inputs, parent)
            proposed = encode({"operation": operation, "intent": self.intent, "policy": sha384(self.policy).hexdigest(),
                               "response": response, "database": base64.b64encode(database).decode()})
            if len(proposed) > LIMIT:
                raise ValueError("Authority state exceeds bound")
            self.journal.request(action, proposed)
            committed = self.journal.request(action)
            if committed is None:
                raise OSError("Authority journal write unconfirmed")
        entry = json.loads(committed)
        if entry["operation"] != operation:
            raise Conflict("another input owns this Authority decision")
        return entry["response"]

    def execution_expectations(self, attempt):
        self.load_enrollment()
        if attempt != self.intent["statement"]["attempt_id"]:
            raise Conflict("different enrolled attempt")
        def decision(slot):
            data = self.journal.request(slot)
            if data is None:
                raise Conflict("decision has not been committed")
            row = json.loads(data)
            if row["intent"] != self.intent or row["policy"] != sha384(self.policy).hexdigest():
                raise Conflict("decision belongs to another enrollment")
            return row["response"]
        issued = decision("issue-launch")["launch"]
        authorized = json.loads(bytes(decision("admit")["signed_authorization"]))["statement"]
        receipt = decision("accept-encrypted")["statement"]
        expected = {"container_id": issued["container_id"], "grant_sha384": authorized["grant_sha384"],
                    "admission_context_sha384": authorized["context_sha384"]}
        validity = issued["challenge"]["statement"]["validity"]
        def in_window(t):
            return type(t) is int and max(receipt["appraised_at"], validity["not_before"]) <= t < validity["expires"]
        slot = "execution-expectations"
        stored = self.journal.request(slot)
        if stored is None:
            now = int(time.time())
            if not in_window(now):
                raise Conflict("archive qualification window is closed")
            self.journal.request(slot, encode({**expected, "appraisal_at": now}))
            stored = self.journal.request(slot)
        if stored is None:
            raise OSError("unconfirmed execution expectations")
        value = json.loads(stored)
        if value != {**expected, "appraisal_at": value.get("appraisal_at")} or not in_window(value.get("appraisal_at")):
            raise Conflict("stored expectations differ from authorized admission")
        return value

    def transition(self, action, inputs, parent):
        with tempfile.TemporaryDirectory(dir=self.config["scratch"]) as tmp:
            root = Path(tmp)
            state, policy = root/"state.sqlite", root/"policy.json"
            policy.write_bytes(self.policy)
            def invoke(name, *args):
                result = subprocess.run([self.config["binary"], name, policy, state, self.config["key"], *args],
                                        capture_output=True, timeout=80)
                if result.returncode:
                    raise ValueError("Authority rejected the transition")
                return result.stdout
            if parent:
                state.write_bytes(base64.b64decode(parent["database"], validate=True))
            else:
                invoke("init")
            if action in ("issue-launch", "admit"):
                if action == "issue-launch":
                    documents = [json.loads(self.policy)["trust"]["hardware"], self.intent, parent["response"]]
                    args = []
                    for index, doc in enumerate(documents):
                        item = root / str(index)
                        item.write_bytes(encode(doc))
                        args.append(item)
                    name = "capsule"
                else:
                    if not isinstance(inputs[0], str) or not re.fullmatch(r"[a-f0-9]{64}", inputs[0]):
                        raise ValueError("invalid guest nonce")
                    slot = json.loads(self.journal.request("issue-launch"))
                    if slot["intent"] != self.intent or slot["policy"] != sha384(self.policy).hexdigest():
                        raise Conflict("launch enrollment differs from admission")
                    item = root / "launch"
                    item.write_bytes(encode(slot["response"]))
                    name, args = "receipt", [item, inputs[0]]
                template = Path(self.config["launch_template"])
                if action == "issue-launch" and self.pod is not None:
                    capsule = json.loads((template / "capsule.json").read_bytes())
                    capsule["launch"]["container_id"] = self.pod["caa"]["container_id"]
                    template = root / "template"
                    template.mkdir()
                    (template / "capsule.json").write_bytes(encode(capsule))
                result = subprocess.run([self.config["launch_binary"], name, self.config["launch_work"],
                                         template, *args], capture_output=True, timeout=30)
                if result.returncode:
                    raise ValueError("Authority rejected launch admission")
                return json.loads(result.stdout), state.read_bytes()
            args = []
            for i, value in enumerate(inputs):
                if i == 0 and action != "begin":
                    if not isinstance(value, str) or not re.fullmatch(r"[a-zA-Z0-9_.:-]{1,128}", value):
                        raise ValueError("invalid challenge ID")
                    args.append(value)
                else:
                    path = root / str(i)
                    path.write_bytes(encode(value))
                    args.append(path)
            response = json.loads(invoke(action, *args))
            with sqlite3.connect(state) as db:
                if db.execute("PRAGMA wal_checkpoint(TRUNCATE)").fetchone()[0]:
                    raise OSError("Authority checkpoint is busy")
            return response, state.read_bytes()


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_POST(self):
        action = self.path.removeprefix("/v1/")
        if self.path != "/v1/" + action or action not in (*ACTIONS, "execution-expectations"):
            return self.send_error(404)
        fingerprint = sha256(self.connection.getpeercert(binary_form=True)).hexdigest()
        reader = getattr(self.server, "expectations_reader", None)
        if fingerprint != self.server.client_pin and not (action == "execution-expectations" and fingerprint == reader):
            return self.send_error(403)
        lengths = self.headers.get_all("Content-Length") or []
        if self.headers.get("Transfer-Encoding") or len(lengths) != 1 or not re.fullmatch(r"[0-9]{1,8}", lengths[0]):
            return self.send_error(400)
        n = int(lengths[0])
        if not 0 < n <= 2 << 20:
            return self.send_error(413)
        try:
            raw = self.rfile.read(n)
            if len(raw) != n:
                raise ValueError("short request")
            inputs = json.loads(raw)
            if action == "execution-expectations":
                if not isinstance(inputs, list) or len(inputs) != 1:
                    raise ValueError("expected an attempt selector")
                wire = encode(self.server.authority.execution_expectations(inputs[0]))
            else:
                wire = encode(self.server.authority.execute(action, inputs))
        except Conflict:
            return self.send_error(409)
        except (ValueError, KeyError, TypeError):
            return self.send_error(422)
        except (OSError, subprocess.TimeoutExpired, sqlite3.Error):
            return self.send_error(503)
        self.send_response(200)
        self.send_header("Content-Length", str(len(wire)))
        self.end_headers()
        self.wfile.write(wire)


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("config", type=Path)
    cfg = json.loads(p.parse_args().config.read_bytes())
    os.umask(0o077)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.load_cert_chain(cfg["cert"], cfg["tls_key"])
    ctx.load_verify_locations(cfg["client_ca"])
    ctx.verify_mode = ssl.CERT_REQUIRED
    sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "collector"))
    from tls_api import PrivateServer
    with PrivateServer((cfg["host"], cfg["port"]), Handler) as server:
        server.context = ctx
        server.client_pin = cfg["client_sha256"]
        server.expectations_reader = cfg.get("expectations_reader_sha256")
        server.authority = Authority(cfg)
        server.serve_forever()


if __name__ == "__main__":
    main()
