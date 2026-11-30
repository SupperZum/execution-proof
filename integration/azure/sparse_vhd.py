"""Plan a bounded direct upload of a fixed VHD to an Azure managed disk."""

import argparse
from base64 import b64encode
from email.utils import formatdate
from hashlib import md5, sha384
import json
import os
import re
import sys
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit
from urllib.request import Request, ProxyHandler, build_opener
from xml.etree import ElementTree

from arm_identity import _NoRedirect

PAGE = 512
CHUNK = 4 << 20
EMPTY = b"\0" * CHUNK


def inventory(stream, *, trim_zero_pages=False):
    whole = sha384()
    ranges = []
    start = 0
    for block in iter(lambda: stream.read(CHUNK), b""):
        whole.update(block)
        if block != EMPTY[:len(block)]:
            if trim_zero_pages:
                first = (len(block) - len(block.lstrip(b"\0"))) // PAGE * PAGE
                last = (len(block.rstrip(b"\0")) + PAGE - 1) // PAGE * PAGE
                payload = block[first:last]
                ranges.append((start + first, len(payload), sha384(payload).hexdigest()))
            else:
                ranges.append((start, len(block), sha384(block).hexdigest()))
        start += len(block)
    if start <= PAGE or start % PAGE:
        raise ValueError("expected an aligned fixed VHD")
    stream.seek(-PAGE, os.SEEK_END)
    footer = stream.read(PAGE)
    if (footer[:8] != b"conectix" or int.from_bytes(footer[60:64], "big") != 2
            or int.from_bytes(footer[48:56], "big") != start - PAGE):
        raise ValueError("expected a fixed VHD footer matching the virtual size")
    return start, whole.hexdigest(), ranges


def merged(ranges):
    result = []
    for start, end in ranges:
        if end < start or start % PAGE or (end + 1) % PAGE or (result and start <= result[-1][1]):
            raise ValueError("invalid Azure page range")
        if result and start == result[-1][1] + 1:
            result[-1][1] = end
        else:
            result.append([start, end])
    return result


def disk_url(raw, signed=True):
    url = raw.strip()
    parsed = urlsplit(url)
    if (parsed.scheme != "https" or parsed.username is not None or parsed.password is not None
            or parsed.fragment or parsed.port not in (None, 443, 8443)
            or not parsed.hostname
            or not re.fullmatch(r"(?:[a-z0-9-]+\.){1,3}blob\.(?:core\.windows\.net|storage\.azure\.net)",
                                parsed.hostname)
            or not parsed.path.startswith("/") or bool(parsed.query) != signed):
        raise ValueError("unexpected Azure Page Blob URL")
    return url


def request(opener, url, method, expected, headers=None, data=None, maximum=0):
    request_headers = {"x-ms-version": "2023-11-03", "x-ms-date": formatdate(usegmt=True),
                       **(headers or {})}
    try:
        with opener.open(Request(url, data=data, method=method, headers=request_headers), timeout=40) as response:
            if response.status != expected:
                raise ValueError(f"unexpected status from Azure disk ({response.status})")
            output = response.read(maximum + 1)
            if len(output) > maximum:
                raise ValueError("Azure disk response exceeds expected size")
            return response.headers, output
    except HTTPError as error:
        raise ValueError(f"Azure disk request rejected ({error.code})") from None
    except (URLError, TimeoutError):
        raise ValueError("Azure disk request unavailable") from None


def component(url, name):
    return url + ("&" if urlsplit(url).query else "?") + "comp=" + name


def upload(stream, ranges, url, *, authorization=None, size=None):
    opener = build_opener(ProxyHandler({}), _NoRedirect())
    headers = {"Authorization": authorization} if authorization else {}
    if authorization:
        request(opener, url, "PUT", 201, {
            **headers, "x-ms-blob-type": "PageBlob", "x-ms-blob-content-length": str(size),
            "If-None-Match": "*",
        }, b"")
    for start, length, digest in ranges:
        stream.seek(start)
        block = stream.read(length)
        if len(block) != length or sha384(block).hexdigest() != digest:
            raise ValueError("VHD changed after inventory")
        request(opener, component(url, "page"), "PUT", 201, {
            **headers,
            "x-ms-page-write": "update", "x-ms-range": f"bytes={start}-{start + length - 1}",
            "Content-MD5": b64encode(md5(block, usedforsecurity=False).digest()).decode(),
        }, block)


def verify(size, digest, ranges, url, *, authorization=None):
    opener = build_opener(ProxyHandler({}), _NoRedirect())
    auth = {"Authorization": authorization} if authorization else {}
    headers, wire = request(opener, component(url, "pagelist"), "GET", 200, auth, maximum=512 << 10)
    if int(headers.get("x-ms-blob-content-length", "-1")) != size:
        raise ValueError("Azure disk has a different logical length")
    etag = headers.get("ETag")
    if not etag:
        raise ValueError("Azure disk page list is missing its ETag")
    document = ElementTree.fromstring(wire)
    remote = [(int(node.findtext("Start")), int(node.findtext("End"))) for node in document]
    if document.tag != "PageList" or any(node.tag != "PageRange" for node in document):
        raise ValueError("unexpected Azure disk page list")
    expected = [(start, start + length - 1) for start, length, _ in ranges]
    if merged(remote) != merged(expected):
        raise ValueError("Azure disk has different active pages")
    whole = sha384()
    previous = 0
    for start, length, block_digest in ranges:
        while previous < start:
            amount = min(start - previous, CHUNK)
            whole.update(EMPTY[:amount])
            previous += amount
        end = start + length - 1
        head, block = request(opener, url, "GET", 206, {
            **auth, "x-ms-range": f"bytes={start}-{end}", "If-Match": etag,
        }, maximum=length)
        if (head.get("Content-Range") != f"bytes {start}-{end}/{size}"
                or len(block) != length or sha384(block).hexdigest() != block_digest):
            raise ValueError("Azure disk page content differs from VHD")
        whole.update(block)
        previous += length
    while previous < size:
        amount = min(size - previous, CHUNK)
        whole.update(EMPTY[:amount])
        previous += amount
    if whole.hexdigest() != digest:
        raise ValueError("reconstructed Azure disk SHA-384 differs from VHD")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("plan", "upload", "verify"))
    parser.add_argument("vhd")
    parser.add_argument("--expected-sha384", required=True)
    parser.add_argument("--byte-budget", required=True, type=int,
                        help="budget for both upload and readback bodies together")
    parser.add_argument("--storage-blob-url", help="plain HTTPS URL when using a Storage bearer token on stdin")
    parser.add_argument("--trim-zero-pages", action="store_true",
                        help="omit zero-filled edge pages in each request and readback")
    args = parser.parse_args()
    try:
        with open(args.vhd, "rb") as stream:
            size, digest, ranges = inventory(stream, trim_zero_pages=args.trim_zero_pages)
            count = sum(length for _, length, _ in ranges)
            if digest != args.expected_sha384 or not 0 < 2 * count <= args.byte_budget:
                raise ValueError("VHD SHA-384 or combined transfer budget mismatch")
            if args.action != "plan":
                credential = sys.stdin.readline(32 << 10).strip()
                if args.storage_blob_url:
                    url = disk_url(args.storage_blob_url, signed=False)
                    if not re.fullmatch(r"[A-Za-z0-9_.~+/-]+=*", credential):
                        raise ValueError("invalid Azure Storage bearer token")
                    auth = "Bearer " + credential
                else:
                    url, auth = disk_url(credential), None
                if args.action == "upload":
                    upload(stream, ranges, url, authorization=auth, size=size)
                else:
                    verify(size, digest, ranges, url, authorization=auth)
        print(json.dumps({"action": args.action, "vhd_bytes": size, "vhd_sha384": digest,
                          "ranges": len(ranges), "upload_body_bytes": count,
                          "readback_body_bytes": count, "combined_body_bytes": 2 * count}))
    except (OSError, ValueError, TypeError, ElementTree.ParseError) as error:
        parser.exit(2, f"Azure sparse VHD operation failed ({type(error).__name__}): {error}\n")


if __name__ == "__main__":
    main()
