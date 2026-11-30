"""TCP-only demo management path into the isolated bootstrap namespace.

NMAS still performs SSH authentication and verifies the device's host key end to
end.  The proxy sees opaque SSH bytes and accepts only the NMAS host address.
"""

import argparse
import socket
import threading


def pump(source, destination):
    try:
        while data := source.recv(65536):
            destination.sendall(data)
    except OSError:
        pass
    finally:
        try:
            destination.shutdown(socket.SHUT_WR)
        except OSError:
            pass


def forward(client, target, port=22):
    try:
        remote = socket.create_connection((target, port), timeout=10)
        with remote, client:
            remote.settimeout(None)
            worker = threading.Thread(target=pump, args=(client, remote), daemon=True)
            worker.start()
            pump(remote, client)
            worker.join(timeout=2)
    except (OSError, TimeoutError):
        client.close()


def main(argv=None, *, max_clients=None, ready=None):
    """Serve until killed (``max_clients`` bounds the accepted connections; ``ready(port)`` reports the bound port)."""
    parser = argparse.ArgumentParser()
    parser.add_argument("--listen", required=True)
    parser.add_argument("--port", required=True, type=int)
    parser.add_argument("--target", required=True)
    parser.add_argument("--target-port", type=int, default=22)
    parser.add_argument("--allow-source", required=True)
    args = parser.parse_args(argv)
    accepted = 0
    with socket.socket() as listener:
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        listener.bind((args.listen, args.port))
        listener.listen(16)
        if ready is not None:
            ready(listener.getsockname()[1])
        while max_clients is None or accepted < max_clients:
            client, peer = listener.accept()
            accepted += 1
            if peer[0] != args.allow_source:
                client.close()
                continue
            threading.Thread(target=forward, args=(client, args.target, args.target_port), daemon=True).start()


if __name__ == "__main__":
    main()
