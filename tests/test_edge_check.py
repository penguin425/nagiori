"""Offline tests of the edge checker. tests/dev.py exercises real loopback mTLS."""
from contextlib import redirect_stderr
import io
import json
import os
from pathlib import Path
import ssl
import tempfile
import unittest
from unittest.mock import Mock, patch

from scripts import edge_check as edge


REFERENCE = b'{"manifest":{"version":3,"network":"private-snapshot"},"lease":{"version":3,"expires":4102444800}}\n'
INDEX = json.dumps({"snapshot_etag": edge.etag(REFERENCE), "requests": []}).encode()
UPGRADE = ("Upgrade: websocket\r\nConnection: Upgrade\r\n"
           "Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n")
PONG = b"\x8a\x10the sample nonce"
CLOSE = b"\x88\x02\x03\xf0"
READY = "READY Disable API access for the test device now.\n"


def response(code, body=b"", tag=None, extra=""):
    headers = f"HTTP/1.1 {code} Test\r\nContent-Length: {len(body)}\r\n"
    if tag:
        headers += f"ETag: {tag}\r\n"
    sock = Mock()
    sock.makefile.return_value = io.BytesIO((headers + extra + "\r\n").encode() + body)
    result = edge.http.client.HTTPResponse(sock)
    result.begin()
    return result


def exchanges():
    # A weak ETag is accepted only if its digest matches, as in the Rust client.
    yield response(200, INDEX, "W/" + edge.etag(INDEX))
    yield response(200, REFERENCE, edge.etag(REFERENCE))
    for data in (INDEX, REFERENCE):
        yield response(304, tag=edge.etag(data))
        yield response(403)
        yield response(403)


class EdgeCheck(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        folder = Path(temp.name)
        self.config = folder / "allowed.json"
        self.spare = folder / "denied.json"
        self.reference = folder / "reference.json"
        self.reference.write_bytes(REFERENCE)
        self.args = ["--config", str(self.config), "--denied-config", str(self.spare),
                     "--snapshot", str(self.reference)]
        for name, path, value in (("laptop", self.config, b"a"), ("spare", self.spare, b"b")):
            self.cfg = {"origin": "https://private.example", "cert": name + ".pem", "key": name + ".key"}
            path.write_text(json.dumps(self.cfg))
            (folder / self.cfg["cert"]).write_text(ssl.DER_cert_to_PEM_cert(value))
            self.key = folder / self.cfg["key"]
            self.key.write_bytes(b"private-key")
            self.key.chmod(0o600)
        self.enterContext(patch.object(ssl.SSLContext, "load_cert_chain"))
        self.enterContext(patch.object(ssl.SSLContext, "load_default_certs"))
        self.http = self.enterContext(patch.object(edge.http.client, "HTTPSConnection"))
        self.connection = self.http.return_value

    def execute(self, responses, stage=None, *flags):
        # Close even the unused responses after an early negative verdict.
        replies = list(responses)
        for reply in replies:
            if isinstance(reply, edge.http.client.HTTPResponse):
                self.addCleanup(reply.close)
        self.connection.getresponse.side_effect = replies
        result = edge.run(self.args + list(flags))
        output = json.dumps(result)
        for marker in ("private", "laptop", "spare", "reference.json", edge.etag(REFERENCE)[1:-1]):
            self.assertNotIn(marker, output)
        self.assertEqual(result["result"], "fail" if stage else "pass")
        if stage:
            self.assertIs(result["checks"][stage], False)
        return result["checks"]

    def test_verified_tls_get_only_and_conditional_denial(self):
        checks = self.execute(exchanges())
        self.assertNotIn("websocket", checks)
        self.assertTrue(all(checks.values()))
        self.assertEqual(self.http.call_count, 8)
        for call in self.http.call_args_list:
            self.assertEqual(call.args, ("private.example",))
            tls = call.kwargs["context"]
            self.assertTrue(tls.check_hostname)
            self.assertEqual(tls.verify_mode, ssl.CERT_REQUIRED)
            self.assertEqual(tls.minimum_version, ssl.TLSVersion.TLSv1_3)
        calls = self.connection.request.call_args_list
        self.assertTrue(all(c.args[0] == "GET" for c in calls))
        for offset, data in ((2, INDEX), (5, REFERENCE)):
            self.assertEqual(calls[offset].kwargs["headers"], {"If-None-Match": edge.etag(data)})
            self.assertEqual(calls[offset + 1].kwargs["headers"], {})
            self.assertEqual(calls[offset + 2], calls[offset])

    def test_no_redirect_or_error_disclosure(self):
        self.execute([response(302, extra="Location: https://private.example/\r\n")], "sync")
        self.assertEqual(self.http.call_count, 1)
        self.execute([ssl.SSLError("private credentials")], "sync")
        self.execute([], "inputs", "--private-switch")

    def test_invalid_input_fails_before_network(self):
        for changes in ({"origin": "http://private.example"}, {"origin": "https://user@private.example"},
                        {"origin": "https://other.example"}, {"origin": "https://private.example/?x"},
                        {"cert": "laptop.pem"}, {"admin_token_file": "private-token"},
                        {"interval_seconds": 3}, {"notifications": "invalid"}, {"report_status": 1}):
            self.spare.write_text(json.dumps(self.cfg | changes))
            self.execute([], "inputs")
        self.spare.write_text('{"origin":"https://other.example",' + json.dumps(self.cfg)[1:])
        self.execute([], "inputs")
        self.spare.write_text(json.dumps(self.cfg))
        self.reference.write_bytes(b"{}")
        self.execute([], "inputs")
        self.reference.write_bytes(REFERENCE)
        if os.name == "posix":
            self.key.chmod(0o644)
            self.execute([], "inputs")
        self.http.assert_not_called()

    def test_integrity_bounds_and_authorization(self):
        other = REFERENCE.rstrip()
        large = INDEX + b" " * edge.INDEX
        queued = INDEX.replace(b"[]", b"[{}]")
        for position, bad, stage in (
                (0, response(200, INDEX), "sync"),
                (0, response(200, INDEX, edge.etag(other)), "sync"),
                (0, response(200, large, edge.etag(large)), "sync"),
                (0, response(200, queued, edge.etag(queued)), "sync"),
                (1, response(200, other, edge.etag(other)), "snapshot"),
                (2, response(304, tag=edge.etag(other)), "sync_conditional"),
                (3, response(200, INDEX), "sync_denied"),
                (3, response(403, INDEX), "sync_denied"),
                (4, response(403, tag=edge.etag(INDEX)), "sync_denied"),
                (4, response(304), "sync_denied"),
                (5, response(200, REFERENCE), "snapshot_conditional"),
                (6, TimeoutError("private"), "snapshot_denied"),
                (7, response(304), "snapshot_denied")):
            replies = list(exchanges())
            replies[position] = bad
            self.execute(replies, stage)

    @patch.object(os, "urandom", return_value=b"the sample nonce")
    def test_upgrade_requires_rfc6455_accept_and_denial(self, _):
        headers = UPGRADE
        for fields, denied, stage in ((headers, 403, None), (headers, 101, "websocket_denied"),
                                      (headers.replace("s3pP", "bad!"), 403, "websocket"),
                                      (headers + "Sec-WebSocket-Protocol: chat\r\n", 403, "websocket")):
            self.execute([*exchanges(), response(101, extra=fields), response(denied)],
                         stage, "--websocket")

    def watch(self, frames, stage=None, ready=True, bad=None):
        replies = [*exchanges(), response(101, frames, extra=UPGRADE), response(403),
                   response(403), response(403), response(403)]
        if bad is not None:
            replies[bad[0]] = bad[1]
        with patch.object(os, "urandom", side_effect=lambda size: b"the sample nonce"[:size]), \
                redirect_stderr(io.StringIO()) as console:
            checks = self.execute(replies, stage, "--watch-revocation")
        self.assertEqual(console.getvalue(), READY if ready else "")
        return checks

    def test_live_revocation_requires_policy_close_and_three_fresh_denials(self):
        checks = self.watch(PONG + b"\x88\x09\x03\xf0private")
        self.assertEqual(list(checks)[-4:], ["revocation_close", "revoked_sync",
                                            "revoked_snapshot", "revoked_reconnect"])
        self.assertTrue(all(checks.values()))
        self.assertEqual(self.http.call_count, 13)
        calls = self.connection.request.call_args_list
        self.assertTrue(all(c.args[0] == "GET" for c in calls))
        self.assertEqual(calls[10:13], [calls[2], calls[5], calls[8]])
        allowed = self.http.call_args_list[0].kwargs["context"]
        self.assertIsNot(self.http.call_args_list[9].kwargs["context"], allowed)
        for connect in self.http.call_args_list[-3:]:
            self.assertIs(connect.kwargs["context"], allowed)
        writes = self.connection.sock.sendall.call_args_list
        self.assertEqual(len(writes), 2)
        for sent, opcode, payload in zip(writes, (0x89, 0x88), (PONG[2:], CLOSE[2:])):
            frame, = sent.args
            self.assertEqual(frame[:2], bytes((opcode, len(payload) | 0x80)))
            self.assertEqual(bytes(b ^ frame[2 + i % 4] for i, b in enumerate(frame[6:])), payload)

    def test_watch_does_not_signal_before_liveness_and_lease_checks(self):
        for frames in (CLOSE, PONG[:-1] + b"!", PONG[:6], b"\x81\x04sync"):
            self.watch(frames, "revocation_close", ready=False)
        with patch.object(edge.time, "time", return_value=4102444800 - 120):
            self.watch(PONG + CLOSE, "revocation_close", ready=False)

    def test_watch_rejects_unexpected_frames_or_lost_transport(self):
        for frame in (b"", CLOSE[:3], b"\x88\x02\x03\xe8", b"\x88\x01\x03",
                      b"\x88\x03\x03\xf0\xff", b"\x88\x82", b"\x88\x7e", b"\x88\x7f",
                      b"\x08\x02\x03\xf0", b"\xc8\x02\x03\xf0", b"\x81\x04sync" + CLOSE):
            self.watch(PONG + frame, "revocation_close")

    def test_watch_does_not_accept_a_close_alone(self):
        for position, stage in ((10, "revoked_sync"), (11, "revoked_snapshot"), (12, "revoked_reconnect")):
            for reply in (response(403, b"private"), response(403, tag=edge.etag(INDEX)),
                          response(101 if position == 12 else 304), ssl.SSLError("private")):
                self.watch(PONG + CLOSE, stage, bad=(position, reply))

    def test_frame_deadline_does_not_reset_on_partial_reads(self):
        stream, sock = Mock(), Mock()
        stream.read1.side_effect = [b"\x88", b"\x02", CLOSE[2:]]
        with patch.object(edge.time, "monotonic", side_effect=[0, 0, 1, 1, 2, 2, 4]):
            with self.assertRaises(ValueError):
                edge.receive_control(stream, sock, 0x88, 3)
        self.assertEqual([c.args[0] for c in sock.settimeout.call_args_list], [3, 2, 1])


if __name__ == "__main__":
    unittest.main()
