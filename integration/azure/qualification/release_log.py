"""Record public digests from the isolated Azure qualification proxy."""

from hashlib import sha384
import json
import re


def canonical_digest(value):
    wire = json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()
    return sha384(wire).hexdigest()


def unique(pairs):
    if len(pairs) != len(dict(pairs)):
        raise ValueError("ambiguous KBS envelope")
    return dict(pairs)


def observation(request, status, payload):
    # The KBS binds the canonical public recipient to the signed keywrap digest.
    # Never persist the request, JWE, token, response body or headers.
    if not 0 < len(request) <= 128 << 10 or len(payload) > 128 << 10:
        raise ValueError("invalid KBS envelope size")
    message = json.loads(request, object_pairs_hook=unique)
    if set(message) != {"authorization", "recipient"}:
        raise ValueError("invalid release request")
    receipt = None
    if status == 200:
        response = json.loads(payload, object_pairs_hook=unique)
        if (
            set(response) != {"receipt", "jwe"}
            or not isinstance(response["jwe"], str)
            or not re.fullmatch(r"(?:[a-f0-9]{2})+", response["jwe"])
        ):
            raise ValueError("invalid KBS response")
        ciphertext = sha384(bytes.fromhex(response["jwe"])).hexdigest()
        if response["receipt"]["statement"]["ciphertext_sha384"] != ciphertext:
            raise ValueError("KBS ciphertext differs from delivery")
        receipt = canonical_digest(response["receipt"])
    return dict(
        kind="kbs",
        status=status,
        response_bytes=len(payload),
        authorization_sha384=canonical_digest(message["authorization"]),
        recipient_sha384=canonical_digest(message["recipient"]),
        receipt_sha384=receipt,
    )


def public_rows(raw):
    """Refuse the whole log before exporting any bytes outside the service."""
    rows = []
    for line in raw.splitlines():
        row = json.loads(line, object_pairs_hook=unique)
        if row.get("kind") == "registry":
            if (
                set(row) != {"kind", "namespace", "sha256"}
                or row["namespace"] not in ("manifests", "blobs")
                or not re.fullmatch("[a-f0-9]{64}", row["sha256"])
            ):
                raise ValueError("unexpected registry fields")
        elif row.get("kind") == "kbs":
            if (
                set(row)
                != {
                    "kind",
                    "status",
                    "response_bytes",
                    "authorization_sha384",
                    "recipient_sha384",
                    "receipt_sha384",
                }
                or type(row["status"]) is not int
                or row["status"] not in (200, 403)
                or type(row["response_bytes"]) is not int
                or not 0 <= row["response_bytes"] <= 128 << 10
                or (row["status"] == 403) != (row["receipt_sha384"] is None)
                or any(
                    not re.fullmatch("[a-f0-9]{96}", row[key])
                    for key in row
                    if key.endswith("_sha384") and (key != "receipt_sha384" or row["status"] == 200)
                )
            ):
                raise ValueError("unexpected release fields")
        else:
            raise ValueError("unexpected service record")
        rows.append(row)
    if not rows or rows[0]["kind"] != "kbs" or len(rows) > 2048:
        raise ValueError("incomplete release log")
    return rows


def attempt_rows(raw, authorization_sha384):
    """Select one attempt from a relay log shared by sequential attempts.

    The attempt starts at the KBS row for its signed authorization and ends before the
    next KBS row. Rows of other attempts are never exported or interpreted."""
    rows = [json.loads(line, object_pairs_hook=unique) for line in raw.splitlines()]
    starts = [
        index
        for index, row in enumerate(rows)
        if row.get("kind") == "kbs" and row.get("authorization_sha384") == authorization_sha384
    ]
    if len(starts) != 1:
        raise ValueError("attempt absent or repeated in the release log")
    first = starts[0]
    last = next((i for i in range(first + 1, len(rows)) if rows[i].get("kind") == "kbs"), len(rows))
    wire = b"\n".join(json.dumps(row, separators=(",", ":")).encode() for row in rows[first:last])
    return public_rows(wire)
