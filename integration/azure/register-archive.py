"""Register an Azure archive with separately provisioned tenant and verifier inputs."""
import argparse
import json
from pathlib import Path

from archive_delivery import enrollment, register_context
from azure_verifier import AzureVerifier, event
from collector import PACK_LIMIT, TRUST_LIMIT, bounded, encode


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("runtime", "manifest", "policy", "trust", "intent", "expected", "pack", "registrar-tls"):
        parser.add_argument("--" + name, type=Path, required=True)
    args = parser.parse_args()
    trust = encode(json.loads(bounded(args.trust, TRUST_LIMIT)))
    intent = json.loads(bounded(args.intent, 16384))
    expected = json.loads(bounded(args.expected, 16384))
    pack = bounded(args.pack, PACK_LIMIT)
    verifier = AzureVerifier(args.runtime, args.manifest, args.policy)
    verdict = verifier.replay(pack, trust, intent, expected)
    context = enrollment(intent, expected, verdict)
    event(pack, context, verdict)
    wire = encode(context)
    register_context(args.registrar_tls, context["attempt_id"], trust, wire)


if __name__ == "__main__":
    main()
