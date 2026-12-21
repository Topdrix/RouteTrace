import argparse
import json
import socketserver

from route_trace import run_manual_traceroute
from socket_encryption import (
    EncryptedChannel,
    derive_session_key,
    new_private_key,
    public_key_bytes,
)
from socket_protocol import recv_frame, send_frame


class G1SocketHandler(socketserver.BaseRequestHandler):
    def handle(self):
        connection = self.request
        private_key = new_private_key()

        try:
            client_hello = recv_frame(connection)
            if (
                client_hello.get("protocol") != "RouteTrace-G1-G2-v1"
                or client_hello.get("party") != "G2"
                or not client_hello.get("public_key")
            ):
                send_frame(connection, {"type": "error", "message": "Invalid G2 handshake."})
                return

            send_frame(
                connection,
                {
                    "protocol": "RouteTrace-G1-G2-v1",
                    "type": "hello",
                    "party": "G1",
                    "public_key": public_key_bytes(private_key),
                },
            )

            session_key = derive_session_key(private_key, client_hello["public_key"])
            channel = EncryptedChannel(session_key, "G1", "G2")

            while True:
                envelope = recv_frame(connection)
                if envelope.get("party") != "G2" or envelope.get("type") != "encrypted":
                    send_frame(connection, {"type": "error", "message": "Invalid encrypted envelope."})
                    break

                try:
                    plaintext = channel.decrypt(envelope["ciphertext"])
                    request = json.loads(plaintext.decode("utf-8"))
                except (KeyError, ValueError, json.JSONDecodeError) as exc:
                    send_frame(connection, {"type": "error", "message": f"Encrypted payload rejected: {exc}"})
                    break

                if request.get("type") == "ping":
                    response = {"type": "pong", "value": "G1 is ready"}
                elif request.get("type") == "trace":
                    target = str(request.get("target", "")).strip()
                    response = {
                        "type": "trace_result",
                        "target": target,
                        "hops": run_manual_traceroute(
                            target,
                            max_hops=min(max(int(request.get("max_hops", 20)), 1), 64),
                            timeout=max(float(request.get("timeout", 2.0)), 0.1),
                        ),
                    }
                elif request.get("type") == "close":
                    response = {"type": "closed", "value": "G1 connection closed"}
                    envelope = {
                        "protocol": "RouteTrace-G1-G2-v1",
                        "party": "G1",
                        "type": "encrypted",
                        "ciphertext": channel.encrypt(json.dumps(response, separators=(",", ":")).encode("utf-8")),
                    }
                    send_frame(connection, envelope)
                    break
                else:
                    response = {"type": "error", "message": "Unknown G2 request type."}

                envelope = {
                    "protocol": "RouteTrace-G1-G2-v1",
                    "party": "G1",
                    "type": "encrypted",
                    "ciphertext": channel.encrypt(json.dumps(response, separators=(",", ":")).encode("utf-8")),
                }
                send_frame(connection, envelope)
        except (ConnectionError, OSError, ValueError) as exc:
            try:
                send_frame(connection, {"type": "error", "message": str(exc)})
            except (ConnectionError, OSError):
                pass


class G1ThreadingServer(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


def main():
    parser = argparse.ArgumentParser(description="Run the encrypted G1 RouteTrace TCP server.")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8765)
    args = parser.parse_args()

    with G1ThreadingServer((args.host, args.port), G1SocketHandler) as server:
        print(f"G1 server listening on {args.host}:{args.port}")
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            print("\nG1 server stopped.")


if __name__ == "__main__":
    main()
