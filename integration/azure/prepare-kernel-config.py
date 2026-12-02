#!/usr/bin/env python3
"""Resolve built-in Hyper-V and TPM drivers for the Azure Gen2 kernel."""

import argparse
from pathlib import Path
import shutil
import subprocess
import tempfile

BUILTIN = (
    "HYPERV", "HYPERV_VMBUS", "HYPERV_NET", "SCSI", "BLK_DEV_SD", "HYPERV_STORAGE",
    "AMD_MEM_ENCRYPT", "SEV_GUEST", "MTRR", "X86_PAT",
    "TCG_TPM", "TCG_TIS", "TCG_CRB", "SECURITY", "SECURITYFS",
)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", type=Path, required=True)
    parser.add_argument("--base", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--peer-pods", action="store_true", help="include the single-NIC VXLAN data path")
    args = parser.parse_args()
    required = BUILTIN + ((
        "FILE_LOCKING", "NET_NS", "NET_CORE", "INET", "VXLAN", "VETH", "BRIDGE",
        "NETFILTER", "NETFILTER_ADVANCED", "NETFILTER_XTABLES", "NF_CONNTRACK",
        "NETFILTER_XTABLES_LEGACY", "IP_NF_IPTABLES", "IP_NF_IPTABLES_LEGACY", "IP_NF_RAW", "NETFILTER_XT_MATCH_COMMENT", "NETFILTER_XT_TARGET_NOTRACK",
    ) if args.peer_pods else ())
    source = args.source.resolve(strict=True)
    with tempfile.TemporaryDirectory(prefix="azure-kconfig-") as work:
        config = Path(work) / ".config"
        shutil.copyfile(args.base, config)
        settings = [item for flag in required for item in ("--enable", flag)]
        subprocess.run([source / "scripts/config", "--file", config, *settings], check=True)
        subprocess.run(["make", "-C", source, f"O={work}", "ARCH=x86_64", "olddefconfig"], check=True)
        resolved = config.read_text()
        lines = set(resolved.splitlines())
        missing = [flag for flag in required if f"CONFIG_{flag}=y" not in lines]
        if missing:
            parser.error(f"required kernel features were not resolved: {', '.join(missing)}")
        with args.output.open("x") as output:
            output.write(resolved)


if __name__ == "__main__":
    main()
