"""Key release service on the shared VM: derive the ring key form and start the pinned KBS.

`prepare` converts the on-host Ed25519 delivery key into the PKCS#8 v2 form ring
requires, after checking it is the key the measured policy names. `serve` hands the
private image options to the KBS over stdin, so they never appear in argv or env.

A qualification deployment may also pin a denial control: the same configuration
with one different expected workload. `select` chooses which pinned configuration
the next KBS start uses; it never writes a configuration.
"""

import argparse
from hashlib import sha384
import json
import os
from pathlib import Path
import struct
import subprocess
import sys

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

# RFC 5958 OneAsymmetricKey with the optional public key, as required by ring.
PREFIX = bytes.fromhex("3051020101300506032b657004220420")
# A valid permit names the measured workload; the control KBS expects another one.
CONTROL_WORKLOAD = "snp-denial-control"
SELECTIONS = ("stock", "control")


def check(condition, message):
    if not condition:
        raise ValueError(message)


def ring_key(ssh_private, expected_public):
    key = serialization.load_ssh_private_key(ssh_private, password=None)
    check(isinstance(key, Ed25519PrivateKey), "KBS requires the enrolled Ed25519 delivery key")
    private = key.private_bytes(serialization.Encoding.Raw, serialization.PrivateFormat.Raw,
                                serialization.NoEncryption())
    public = key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    check(bytes(expected_public) == public, "KBS delivery key differs from measured policy")
    return PREFIX + private + bytes.fromhex("812100") + public


def prepare(state, config):
    settings = json.loads(config.read_bytes())
    target = Path(settings["kbs_proof_key_path"])
    check(target.parent == state, "KBS key outside its state directory")
    pkcs8 = ring_key((state / "kbs").read_bytes(), settings["policy"]["kbs_proof_public_key"])
    if target.exists():
        check(target.read_bytes() == pkcs8 and not target.stat().st_mode & 0o077, "existing KBS key differs")
        return
    fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "wb") as out:
        out.write(pkcs8)


def control(raw):
    """Derive the denial control from the stock configuration."""
    settings = json.loads(raw)
    check(settings["policy"]["workload_id"] != CONTROL_WORKLOAD, "stock policy already denies")
    settings["policy"]["workload_id"] = CONTROL_WORKLOAD
    return json.dumps(settings, sort_keys=True, separators=(",", ":")).encode()


def paired(stock, denial):
    a, b = json.loads(stock), json.loads(denial)
    check(
        a["policy"]["workload_id"] != CONTROL_WORKLOAD
        and b["policy"]["workload_id"] == CONTROL_WORKLOAD
        and dict(b, policy=dict(b["policy"], workload_id=a["policy"]["workload_id"])) == a,
        "control differs from stock beyond the expected workload",
    )


def selected(path):
    if not path.exists():
        return "stock"
    choice = path.read_text()
    check(choice in SELECTIONS, "unknown KBS selection")
    return choice


def select(path, choice, owner):
    """Run between attempts only, by root. The caller restarts the KBS afterwards."""
    import pwd

    check(choice in SELECTIONS and os.geteuid() == 0, "invalid KBS selection")
    account = pwd.getpwnam(owner)
    temp = path.with_name("." + path.name + ".new")
    fd = os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o400)
    with os.fdopen(fd, "w") as out:
        out.write(choice)
        out.flush()
        os.fchown(out.fileno(), account.pw_uid, account.pw_gid)
        os.fsync(out.fileno())
    os.replace(temp, path)
    return choice


def serve(server, config, options, pin, denial=None, denial_pin=None, selection=None):
    raw = config.read_bytes()
    check(sha384(raw).hexdigest() == pin, "unapproved KBS configuration")
    choice = "stock"
    if denial is not None:
        alternative = denial.read_bytes()
        check(sha384(alternative).hexdigest() == denial_pin, "unapproved KBS control")
        paired(raw, alternative)
        choice = selected(selection)
        if choice == "control":
            config, pin = denial, denial_pin
    # Only public digests: which pinned policy this KBS incarnation enforces.
    print(json.dumps(dict(kbs_policy=choice, config_sha384=pin)), flush=True)
    data = options.read_bytes()
    check(0 < len(data) <= 64 << 10, "unexpected private options")
    proc = subprocess.Popen([str(server), "--serve-snp", str(config), "--credential-stdin"], stdin=subprocess.PIPE)
    proc.stdin.write(struct.pack("!I", len(data)) + data)
    proc.stdin.close()
    sys.exit(proc.wait())


if __name__ == "__main__":
    os.umask(0o077)
    cli = argparse.ArgumentParser(description=__doc__)
    sub = cli.add_subparsers(dest="action", required=True)
    p = sub.add_parser("prepare")
    p.add_argument("state", type=Path)
    p.add_argument("config", type=Path)
    s = sub.add_parser("serve")
    for name in ("server", "config", "options"):
        s.add_argument(name, type=Path)
    s.add_argument("--sha384", required=True)
    s.add_argument("--control", type=Path)
    s.add_argument("--control-sha384")
    s.add_argument("--selection", type=Path)
    c = sub.add_parser("select")
    c.add_argument("selection", type=Path)
    c.add_argument("choice", choices=SELECTIONS)
    c.add_argument("--owner", default="onb17-kbs")
    args = cli.parse_args()
    if args.action == "prepare":
        prepare(args.state, args.config)
    elif args.action == "select":
        print(json.dumps(dict(kbs_policy=select(args.selection, args.choice, args.owner))))
    else:
        check((args.control is None) == (args.control_sha384 is None) == (args.selection is None),
              "incomplete KBS control")
        serve(args.server, args.config, args.options, args.sha384, args.control, args.control_sha384,
              args.selection)
