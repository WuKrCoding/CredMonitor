import ipaddress
import os
import socket
import ssl
import threading
import unittest
from datetime import UTC, datetime, timedelta
from unittest.mock import patch

import trustme
from cryptography import x509

import certificates
import targets


class TargetTests(unittest.TestCase):
    def test_normalization(self):
        config = targets.normalize(
            dict(
                domain_name=" EXAMPLE.COM. ",
                target_value="ignored",
                port="8443",
                proxy="localhost:1080",
            )
        )
        self.assertEqual(
            config,
            dict(
                domain_name="example.com",
                target_type="dns",
                target_value=None,
                port=8443,
                proxy="socks5://localhost:1080",
            ),
        )
        for data in (
            dict(domain_name="  "),
            dict(domain_name="bad/path"),
            dict(port=0),
            dict(port=True),
            dict(port=80.5),
            dict(port=65536),
            dict(target_type="bad"),
            dict(target_type="ip", target_value="example.test"),
            dict(proxy="unknown://test"),
            dict(proxy="https://proxy.test"),
            dict(proxy="http://proxy.test:0"),
            dict(proxy="socks5://a:b@localhost"),
        ):
            with self.subTest(data=data), self.assertRaises(ValueError):
                targets.normalize({"domain_name": "example.test", **data})

    def test_policy_applies_to_final_address_and_proxy(self):
        with (
            patch.object(targets, "TARGETS", (ipaddress.ip_network("10.0.0.0/8"),)),
            patch.object(targets, "PORTS", {443}),
        ):
            self.assertTrue(targets.approved("10.2.3.4"))
            self.assertFalse(targets.approved("::ffff:127.0.0.1"))
            with self.assertRaises(ValueError):
                targets.normalize(dict(domain_name="test.example", port=8080))
            with (
                patch(
                    "targets.socket.getaddrinfo",
                    return_value=[
                        (None, None, None, None, (ip, 0))
                        for ip in ["10.2.3.4", "192.168.0.1"]
                    ],
                ),
                self.assertRaises(ValueError),
            ):
                targets.addresses("test.example")
        with (
            patch.object(targets, "PROXIES", (ipaddress.ip_network("10.0.0.0/8"),)),
            self.assertRaises(ValueError),
        ):
            targets.normalize(
                dict(domain_name="test.example", proxy="socks5://192.168.1.1:1080")
            )

    def test_pinned_proxy(self):
        with patch("targets.socks.socksocket") as sock:
            targets.connect(
                "10.2.3.4", 443, (targets.socks.SOCKS5, "127.0.0.1", 1080), 3
            )
            sock.return_value.set_proxy.assert_called_once_with(
                targets.socks.SOCKS5, "127.0.0.1", 1080, rdns=False
            )
            sock.return_value.connect.assert_called_once_with(("10.2.3.4", 443))

    def test_bad_legacy_proxy_never_connects(self):
        with patch("targets.connect") as connect:
            result = certificates.check_cert_expiry("example.test", proxy="bad://test")
            self.assertFalse(result["success"])
            connect.assert_not_called()


class TLSChecks(unittest.TestCase):
    def setUp(self):
        self.ca = trustme.CA()
        self.now = datetime.now(UTC)

    def probe(self, leaf, trust=True):
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        leaf.configure_cert(ctx)
        threads = []

        def server(sock):
            try:
                with sock, ctx.wrap_socket(sock, server_side=True):
                    pass
            except ssl.SSLError:
                pass

        def connect(*args):
            client, peer = socket.socketpair()
            peer.settimeout(4)
            thread = threading.Thread(target=server, args=(peer,))
            threads.append(thread)
            thread.start()
            return client

        with (
            self.ca.cert_pem.tempfile() as path,
            patch.dict(os.environ, CA_BUNDLE=path if trust else ""),
            patch("targets.endpoints", return_value=(["10.0.0.1"], None)),
            patch("targets.connect", side_effect=connect),
        ):
            result = certificates.check_cert_expiry("monitor.test")
        for thread in threads:
            thread.join(5)
            self.assertFalse(thread.is_alive())
        self.assertTrue(result["success"], result)
        return result

    def test_identity_and_trust_independent(self):
        for name, trust, status in (
            ("monitor.test", True, "valid"),
            ("other.test", True, "untrusted"),
            ("monitor.test", False, "untrusted"),
            ("other.test", False, "untrusted"),
        ):
            with self.subTest(name=name, trust=trust):
                result = self.probe(
                    self.ca.issue_cert(name, not_after=self.now + timedelta(days=61)),
                    trust,
                )
                self.assertEqual(result["status"], status)
                self.assertEqual(result["date_status"], "valid")
                self.assertEqual(result["chain_valid"], trust)
                self.assertEqual(result["hostname_valid"], name == "monitor.test")
                self.assertIn(result["days_remaining"], [60, 61])

    def test_dates(self):
        for start, end, status in [
            (-40, -1, "expired"),
            (1, 10, "invalid"),
            (-20, 15, "warning"),
        ]:
            with self.subTest(status=status):
                leaf = self.ca.issue_cert(
                    "monitor.test",
                    not_before=self.now + timedelta(days=start),
                    not_after=self.now + timedelta(days=end),
                )
                result = self.probe(leaf)
                self.assertEqual(result["status"], status)
                self.assertEqual(result["date_status"], status)
                self.assertTrue(result["expiry_date"])

    def test_ip_and_wildcard(self):
        cert = x509.load_pem_x509_certificate(
            self.ca.issue_cert("10.0.0.1", "*.example.test").cert_chain_pems[0].bytes()
        )
        self.assertTrue(certificates.matches(cert, "10.0.0.1"))
        self.assertTrue(certificates.matches(cert, "a.example.test"))
        self.assertFalse(certificates.matches(cert, "a.b.example.test"))

    def test_http_proxy_and_cname_pin_address_but_keep_sni(self):
        """Loopback fixture terminates TLS itself, never forwards traffic."""
        from concurrent.futures import ThreadPoolExecutor
        from types import SimpleNamespace

        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.ca.issue_cert("monitor.test").configure_cert(ctx)
        names = []
        ctx.set_servername_callback(lambda sock, name, context: names.append(name))

        def handle(listener):
            peer, _ = listener.accept()
            with peer:
                peer.settimeout(3)
                data = b""
                while b"\r\n\r\n" not in data:
                    chunk = peer.recv(1024)
                    if not chunk:
                        break
                    data += chunk
                self.assertTrue(data.startswith(b"CONNECT 10.1.2.3:8443 HTTP/1.1"))
                peer.sendall(b"HTTP/1.1 200 OK\r\n\r\n")
                with ctx.wrap_socket(peer, server_side=True):
                    pass

        with socket.socket() as listener, ThreadPoolExecutor(max_workers=1) as workers:
            listener.settimeout(4)
            listener.bind(("127.0.0.1", 0))
            listener.listen()
            future = workers.submit(handle, listener)
            with (
                self.ca.cert_pem.tempfile() as bundle,
                patch.dict(os.environ, CA_BUNDLE=bundle),
                patch(
                    "targets.dns.resolver.resolve",
                    return_value=[SimpleNamespace(target="10.1.2.3.")],
                ),
            ):
                result = certificates.check_cert_expiry(
                    "monitor.test",
                    "cname",
                    port=8443,
                    proxy=f"http://127.0.0.1:{listener.getsockname()[1]}",
                )
            future.result(5)
            self.assertEqual(names, ["monitor.test"])
            self.assertEqual(result["status"], "valid", result)
