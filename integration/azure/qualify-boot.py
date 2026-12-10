#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0

"""Calculate Azure direct-boot references from a qualified platform log and build inputs."""

import argparse
from collections import defaultdict
from dataclasses import dataclass
from hashlib import sha256
import json
from pathlib import Path
import struct
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "gcp-guest"))
from pe_measure import measure

PCRS = (0, 4, 7, 9, 11, 12, 13)
NO_ACTION = 3
FIRMWARE_ACTION = 0x80000007
EFI_APPLICATION = 0x80000003
EFI_VARIABLE_CONFIG = 0x80000001
EFI_VARIABLE_AUTHORITY = 0x800000E0
EFI_IMAGE_SECURITY_DATABASE = bytes.fromhex("cbb219d73a3d9645a3bcdad00e67656f")
EFI_CERT_X509 = bytes.fromhex("a159c0a5e494a74a87b5ab155c2bf072")


@dataclass(frozen=True)
class Event:
    kind: int
    digest: bytes
    data: bytes


def events(log):
    if len(log) > 256 * 1024 or log[32:48] != b"Spec ID Event03\0":
        raise ValueError("expected bounded SHA-256 TCG platform log")
    count, = struct.unpack_from("<I", log, 56)
    if not 1 <= count <= 16:
        raise ValueError("unexpected TPM algorithm count")
    sizes = dict(struct.unpack_from("<HH", log, 60 + i * 4) for i in range(count))
    if len(sizes) != count or sizes.get(0x000B) != 32:
        raise ValueError("platform log has no unique SHA-256 algorithm")
    initial_size, = struct.unpack_from("<I", log, 28)
    offset = 32 + initial_size
    if not 60 + count * 4 < offset <= len(log):
        raise ValueError("invalid TCG platform log header")
    output = defaultdict(list)
    while offset < len(log):
        pcr, kind, bank_count = struct.unpack_from("<III", log, offset)
        offset += 12
        banks = {}
        if not 1 <= bank_count <= count:
            raise ValueError("unexpected event digest count")
        for _ in range(bank_count):
            algorithm, = struct.unpack_from("<H", log, offset)
            offset += 2
            size = sizes[algorithm]
            if algorithm in banks or not 0 < size <= 64 or offset + size > len(log):
                raise ValueError("invalid event digest")
            banks[algorithm] = log[offset:offset + size]
            offset += size
        size, = struct.unpack_from("<I", log, offset)
        offset += 4
        if offset + size > len(log):
            raise ValueError("truncated event payload")
        if pcr in PCRS:
            output[pcr].append(Event(kind, banks[0x000B], log[offset:offset + size]))
        offset += size
    return output


def variable(event):
    chars, size = struct.unpack_from("<QQ", event.data, 16)
    offset = 32 + chars * 2
    if offset + size != len(event.data):
        raise ValueError("invalid measured UEFI variable")
    return event.data[32:offset].decode("utf-16-le"), offset


def replace_db_certificate(db, old, new):
    offset = 0
    result = []
    found = 0
    while offset < len(db):
        length, header, width = struct.unpack_from("<III", db, offset + 16)
        if not 28 <= length <= len(db) - offset or header > length - 28 or width < 16:
            raise ValueError("invalid EFI signature list")
        entry = db[offset:offset + length]
        entries = entry[28 + header:]
        if not entries or len(entries) % width:
            raise ValueError("invalid EFI signature entry size")
        matches = [start for start in range(0, len(entries), width)
                   if entries[start + 16:start + width] == old]
        if matches:
            if len(matches) != 1 or len(entries) != width or entry[:16] != EFI_CERT_X509:
                raise ValueError("qualified signer must occupy one X.509 signature list")
            found += 1
            delta = len(new) - len(old)
            entry = (entry[:16] + struct.pack("<III", length + delta, header, width + delta)
                     + entry[28:28 + header + 16] + new)
        result.append(entry)
        offset += length
    if found != 1:
        raise ValueError("platform signing certificate differs from the measured db")
    return b"".join(result)


def replace_variable(event, offset, data):
    updated = event.data[:24] + struct.pack("<Q", len(data)) + event.data[32:offset] + data
    return Event(event.kind, sha256(updated).digest(), updated)


def reference_pcrs(platform_log, old_cert, new_cert, uki):
    measured = events(platform_log)
    boot = measured[4]
    if [event.kind for event in boot] != [FIRMWARE_ACTION, 4, EFI_APPLICATION]:
        raise ValueError("unknown qualified direct-boot PCR4 sequence")
    if any(event.digest != sha256(event.data).digest() for event in boot[:2]):
        raise ValueError("invalid qualified PCR4 action or separator")
    measured[4][-1] = Event(EFI_APPLICATION, uki, boot[-1].data)

    db_seen = set()
    for index, event in enumerate(measured[7]):
        if event.kind not in (EFI_VARIABLE_CONFIG, EFI_VARIABLE_AUTHORITY):
            continue
        name, start = variable(event)
        if sha256(event.data).digest() != event.digest:
            raise ValueError("invalid qualified PCR7 variable digest")
        if name != "db":
            if event.kind == EFI_VARIABLE_AUTHORITY:
                raise ValueError("unexpected qualified PCR7 signing authority")
            continue
        if event.kind in db_seen or event.data[:16] != EFI_IMAGE_SECURITY_DATABASE:
            raise ValueError("unexpected qualified PCR7 db")
        db_seen.add(event.kind)
        payload = event.data[start:]
        if event.kind == EFI_VARIABLE_AUTHORITY:
            if payload[16:] != old_cert:
                raise ValueError("platform signing certificate differs from the measured authority")
            payload = payload[:16] + new_cert
        else:
            payload = replace_db_certificate(payload, old_cert, new_cert)
        measured[7][index] = replace_variable(event, start, payload)
    if db_seen != {EFI_VARIABLE_CONFIG, EFI_VARIABLE_AUTHORITY}:
        raise ValueError("qualified log is missing db or its signing authority")

    pcrs = []
    for pcr in PCRS:
        value = bytes(32)
        initialized = False
        for event in measured[pcr]:
            if event.kind == NO_ACTION:
                if pcr == 0 and event.data.startswith(b"StartupLocality\0"):
                    locality = event.data.removeprefix(b"StartupLocality\0")
                    if initialized or locality not in (b"\x00", b"\x03"):
                        raise ValueError("unexpected TPM startup locality")
                    value = value[:-1] + locality
                    initialized = True
                continue
            value = sha256(value + event.digest).digest()
            initialized = True
        pcrs.append(value.hex())
    return pcrs


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--platform-log", type=Path, required=True)
    cli.add_argument("--platform-log-sha256", required=True)
    cli.add_argument("--platform-db-certificate", type=Path, required=True)
    cli.add_argument("--db-certificate", type=Path, required=True)
    cli.add_argument("--unsigned-uki", type=Path, required=True)
    args = cli.parse_args()
    platform = args.platform_log.read_bytes()
    if sha256(platform).hexdigest() != args.platform_log_sha256:
        cli.error("platform log hash differs from the qualified reference")
    old_cert = args.platform_db_certificate.read_bytes()
    new_cert = args.db_certificate.read_bytes()
    uki = measure(args.unsigned_uki.read_bytes())["authenticode_sha256"]
    print(json.dumps({
        "firmware_event_log_sha256": "",
        "uki_pe_sha256": uki,
        "boot_pcrs_hex": reference_pcrs(platform, old_cert, new_cert, bytes.fromhex(uki)),
        "secure_boot_db_signer_sha256": sha256(new_cert).hexdigest(),
    }, indent=2))


if __name__ == "__main__":
    main()
