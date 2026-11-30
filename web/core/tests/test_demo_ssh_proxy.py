"""``labs/r4-r6-r7-demo/ssh_proxy.py``: the bootstrap-phase TCP relay in the ZTP service namespace (opaque SSH bytes; only the NMAS
host's source address is forwarded)."""

from __future__ import annotations

import importlib.util
import socket
import threading
from pathlib import Path

from django.conf import settings
from django.test import SimpleTestCase

_SPEC = importlib.util.spec_from_file_location("demo_ssh_proxy", Path(settings.REPO_ROOT) / "labs" / "r4-r6-r7-demo" / "ssh_proxy.py")
P = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(P)


def echo_server():
    """A one-connection echo target on an ephemeral port -> (port, thread)."""
    server = socket.socket()
    server.bind(("127.0.0.1", 0))
    server.listen(1)

    def run():
        with server:
            conn, _ = server.accept()
            with conn:
                while data := conn.recv(65536):
                    conn.sendall(data)
    thread = threading.Thread(target=run, daemon=True)
    thread.start()
    return server.getsockname()[1], thread


def recv_all(sock) -> bytes:
    chunks = []
    while data := sock.recv(65536):
        chunks.append(data)
    return b"".join(chunks)


class PumpTests(SimpleTestCase):
    def test_pump_copies_every_byte_and_half_closes_the_destination(self):
        source, source_peer = socket.socketpair()
        destination, destination_peer = socket.socketpair()
        with source, source_peer, destination, destination_peer:
            source_peer.sendall(b"SSH-2.0-test\r\n" * 100)
            source_peer.shutdown(socket.SHUT_WR)
            P.pump(source, destination)
            self.assertEqual(recv_all(destination_peer), b"SSH-2.0-test\r\n" * 100)

    def test_pump_never_raises_when_the_destination_is_closed(self):
        source, source_peer = socket.socketpair()
        destination, destination_peer = socket.socketpair()
        with source, source_peer, destination_peer:
            destination.close()
            source_peer.sendall(b"bytes")
            source_peer.shutdown(socket.SHUT_WR)
            self.assertIsNone(P.pump(source, destination))


class ForwardTests(SimpleTestCase):
    def test_forward_relays_both_directions_to_the_target(self):
        port, thread = echo_server()
        client, client_peer = socket.socketpair()
        received = []

        def peer():
            client_peer.sendall(b"hello")
            client_peer.shutdown(socket.SHUT_WR)
            received.append(recv_all(client_peer))
        talker = threading.Thread(target=peer, daemon=True)
        talker.start()
        with client_peer:
            P.forward(client, "127.0.0.1", port)          # returns once the target closed its side
            talker.join(timeout=5)
        thread.join(timeout=5)
        self.assertEqual(received, [b"hello"])

    def test_forward_closes_the_client_when_the_target_refuses(self):
        probe = socket.socket()
        probe.bind(("127.0.0.1", 0))
        closed_port = probe.getsockname()[1]
        probe.close()                                   # nothing listens there any more: the connection is refused
        client, client_peer = socket.socketpair()
        with client_peer:
            self.assertIsNone(P.forward(client, "127.0.0.1", closed_port))
            self.assertEqual(client.fileno(), -1)
            self.assertEqual(client_peer.recv(10), b"")


class MainTests(SimpleTestCase):
    @staticmethod
    def argv(allow_source, target_port):
        return ["--listen", "127.0.0.1", "--port", "0", "--target", "127.0.0.1", "--target-port", str(target_port),
                "--allow-source", allow_source]

    def test_main_forwards_a_connection_from_the_allowed_source(self):
        target, thread = echo_server()
        received = []

        def client(port):
            def talk():
                with socket.create_connection(("127.0.0.1", port), timeout=5) as conn:
                    conn.sendall(b"ping")
                    conn.shutdown(socket.SHUT_WR)
                    received.append(recv_all(conn))
            threading.Thread(target=talk, daemon=True).start()
        P.main(self.argv("127.0.0.1", target), max_clients=1, ready=client)   # returns after accepting the one client
        thread.join(timeout=5)
        for _ in range(50):
            if received:
                break
            threading.Event().wait(0.1)
        self.assertEqual(received, [b"ping"])

    def test_main_refuses_a_source_that_is_not_the_nmas_host(self):
        target, _thread = echo_server()
        received = []

        def client(port):
            def talk():
                with socket.create_connection(("127.0.0.1", port), timeout=5) as conn:
                    try:
                        received.append(conn.recv(10))
                    except ConnectionResetError:
                        received.append(b"")
            threading.Thread(target=talk, daemon=True).start()
        P.main(self.argv("192.0.2.1", target), max_clients=1, ready=client)
        for _ in range(50):
            if received:
                break
            threading.Event().wait(0.1)
        self.assertEqual(received, [b""])              # closed without forwarding

    def test_main_rejects_missing_arguments(self):
        with self.assertRaises(SystemExit):
            P.main(["--listen", "127.0.0.1"])
