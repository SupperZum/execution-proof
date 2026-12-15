"""Construct the public Azure verifier policy independently of a submitted archive."""

import json


def read(path):
    return json.loads(path.read_bytes())


def public_policy(inputs, profile="aks"):
    boot = read(inputs / profile / "config.json")
    pod_policy = read(inputs / profile / "snp-role.json")
    release = pod_policy["encrypted"]["release"]
    return {
        "authority_public_key": boot["roots"]["authority_public_key"],
        "tenant_public_key": pod_policy["tenant_public_key"],
        "authority": boot["authority"],
        "tenant": boot["tenant"],
        "audience": pod_policy["intent_audience"],
        "profile_sha384": "e26a1ed027c24af4fd9e9da6dd5e136c5196ebd946d78ba2e865e7d827c2b1cf6ef9000517177a5fcab0aa8e7caf4cf2",
        "launch_policy_sha384": boot["launch_policy_sha384"],
        "image_policy_sha384": boot["image_policy_sha384"],
        "key_release": release,
        "hardware": {
            **read(inputs / profile / "boot-reference.json"),
            "maa": read(inputs / "maa-pins.json"),
            "cpu": "Milan",
            "launch_measurement_hex": "",
            "launch_policy": 196639,
            "minimum_tcb": [0, 0, 1, 0],
        },
        "amd_crl_der": list((inputs / "Milan.crl").read_bytes()),
    }
