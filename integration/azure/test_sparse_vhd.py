from hashlib import sha384
import io
import unittest
from unittest.mock import patch

import sparse_vhd


class SparseVhd(unittest.TestCase):
    def fixture(self):
        payload = b"\x01" * sparse_vhd.PAGE + bytes(2 * sparse_vhd.CHUNK - sparse_vhd.PAGE)
        footer = bytearray(sparse_vhd.PAGE)
        footer[:8] = b"conectix"
        footer[48:56] = len(payload).to_bytes(8, "big")
        footer[60:64] = (2).to_bytes(4, "big")
        return payload + footer

    @patch("sparse_vhd.request")
    def test_range_readback_reconstructs_holes_and_checks_bytes(self, request):
        content = self.fixture()
        size, digest, ranges = sparse_vhd.inventory(io.BytesIO(content))
        self.assertEqual(digest, sha384(content).hexdigest())
        self.assertEqual([r[:2] for r in ranges], [
            (0, sparse_vhd.CHUNK), (2 * sparse_vhd.CHUNK, sparse_vhd.PAGE),
        ])
        pages = (
            "<PageList><PageRange><Start>0</Start>"
            f"<End>{sparse_vhd.CHUNK - 1}</End></PageRange><PageRange>"
            f"<Start>{2 * sparse_vhd.CHUNK}</Start><End>{size - 1}</End></PageRange></PageList>"
        ).encode()
        first = ({"x-ms-blob-content-length": str(size), "ETag": '"v1"'}, pages)
        answers = [first] + [
            ({"Content-Range": f"bytes {start}-{start + length - 1}/{size}"},
             content[start:start + length])
            for start, length, _ in ranges
        ]
        request.side_effect = answers
        sparse_vhd.verify(size, digest, ranges, "https://storage.example/disk?opaque")
        request.side_effect = [first, (answers[1][0], b"\0" * sparse_vhd.CHUNK)]
        with self.assertRaisesRegex(ValueError, "content differs"):
            sparse_vhd.verify(size, digest, ranges, "https://storage.example/disk?opaque")
        request.side_effect = [(first[0], pages.replace(b"<Start>0</Start>", b"<Start>512</Start>"))]
        with self.assertRaisesRegex(ValueError, "different active pages"):
            sparse_vhd.verify(size, digest, ranges, "https://storage.example/disk?opaque")

    @patch("sparse_vhd.request")
    def test_trim_zero_edge_pages_keeps_the_full_vhd_hash(self, request):
        data = bytearray(self.fixture())
        data[:sparse_vhd.PAGE] = bytes(sparse_vhd.PAGE)
        data[sparse_vhd.PAGE + 1] = 1
        size, digest, ranges = sparse_vhd.inventory(io.BytesIO(data), trim_zero_pages=True)
        self.assertEqual(digest, sha384(data).hexdigest())
        self.assertEqual([r[:2] for r in ranges], [
            (sparse_vhd.PAGE, sparse_vhd.PAGE), (size - sparse_vhd.PAGE, sparse_vhd.PAGE),
        ])
        page_list = "<PageList>" + "".join(
            f"<PageRange><Start>{start}</Start><End>{start + length - 1}</End></PageRange>"
            for start, length, _ in ranges
        ) + "</PageList>"
        request.side_effect = [({"x-ms-blob-content-length": str(size), "ETag": '"v1"'}, page_list.encode())] + [
            ({"Content-Range": f"bytes {start}-{start + length - 1}/{size}"}, data[start:start + length])
            for start, length, _ in ranges
        ]
        sparse_vhd.verify(size, digest, ranges, "https://storage.example/disk?opaque")


if __name__ == "__main__":
    unittest.main()
