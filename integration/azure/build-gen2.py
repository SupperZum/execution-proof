#!/usr/bin/env python3
"""Sign the measured boot executable and package it as a fixed Azure Gen2 VHD."""

import argparse
import hashlib
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

GUEST = Path(__file__).resolve().parents[1] / "gcp-guest"
MIB = 1024 * 1024
sys.path.insert(0, str(GUEST))
from pe_measure import measure


def run(*argv):
    subprocess.run(argv, check=True)


def sha384(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha384").hexdigest()


def verify_fixed_vhd(path, raw_size):
    with path.open("rb") as stream:
        stream.seek(-512, 2)
        footer = stream.read(512)
    if (len(footer) != 512 or footer[:8] != b"conectix"
            or struct.unpack_from(">Q", footer, 16)[0] != (1 << 64) - 1
            or struct.unpack_from(">Q", footer, 48)[0] != raw_size
            or struct.unpack_from(">I", footer, 60)[0] != 2
            or raw_size % MIB or raw_size + 512 != path.stat().st_size):
        raise ValueError("the VHD must be fixed, 1 MiB aligned and match the source disk")
    checksum = struct.unpack_from(">I", footer, 64)[0]
    if checksum != (~(sum(footer[:64]) + sum(footer[68:])) & 0xFFFFFFFF):
        raise ValueError("fixed VHD footer checksum differs")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--pe", type=Path, required=True)
    parser.add_argument("--boot-key", type=Path, required=True)
    parser.add_argument("--boot-cert", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=False)
    signed = output / "bootx64.efi"
    vhd = output / "disk.vhd"
    run("sbsign", "--key", args.boot_key, "--cert", args.boot_cert, "--output", signed, args.pe)
    run("sbverify", "--cert", args.boot_cert, signed)
    reference = measure(args.pe.read_bytes())
    data = signed.read_bytes()
    directory = reference["security_directory_offset"]
    start, size = struct.unpack_from("<II", data, directory)
    if not size or start + size != len(data):
        raise ValueError("signed EFI certificate table is outside the expected layout")
    covered = bytearray(data[:start])
    struct.pack_into("<II", covered, directory, 0, 0)
    measured = measure(covered)
    if measured["authenticode_sha256"] != reference["authenticode_sha256"]:
        raise ValueError("signing changed the measured EFI payload")
    with tempfile.TemporaryDirectory(prefix="azure-gen2-", dir=output) as path:
        scratch = Path(path)
        run(sys.executable, "-B", GUEST / "build-disk.py", "--pe", signed, "--output", scratch / "gpt")
        run("tar", "-xzf", scratch / "gpt/disk.tar.gz", "-C", scratch, "disk.raw")
        raw = scratch / "disk.raw"
        run("qemu-img", "convert", "-f", "raw", "-O", "vpc", "-o", "subformat=fixed,force_size=on", raw, vhd)
        verify_fixed_vhd(vhd, raw.stat().st_size)
        run("qemu-img", "compare", "-f", "raw", "-F", "vpc", raw, vhd)
    print_receipt = {
        "uki_pe_sha256": measured["authenticode_sha256"],
        "unsigned_pe_sha384": sha384(args.pe),
        "signed_pe_sha384": sha384(signed),
        "boot_certificate_sha384": sha384(args.boot_cert),
        "disk_vhd_sha384": sha384(vhd),
        "disk_bytes": vhd.stat().st_size,
    }
    (output / "image-receipt.json").write_text(json.dumps(print_receipt, indent=2) + "\n")


if __name__ == "__main__":
    main()
