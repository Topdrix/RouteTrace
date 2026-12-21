import argparse
import json

from socket_encryption import (
    EncryptedChannel,
    derive_session_key,
    new_private_key,
    public_key_bytes,
)
from socket_protocol import create_tcp_connection, recv_frame, send_frame


def connect_g2(host="127.0.0.1", port=8765, timeout=10):
    connection = create_tcp_connection(host, port, timeout)
    private_key = new_private_key()

    send_frame(
        connection,
        {
            "protocol": "RouteTrace-G1-G2-v1",
            "party": "G2",
            "public_key": public_key_bytes(private_key),
        },
    )

    server_hello = recv_frame(connection)
    if (
        server_hello.get("protocol") != "RouteTrace-G1-G2-v1"
        or server_hello.get("party") != "G1"
        or not server_hello.get("public_key")
    ):
        connection.close()
        raise ConnectionError("Invalid G1 handshake.")

    session_key = derive_session_key(private_key, server_hello["public_key"])
    return connection, EncryptedChannel(session_key, "G2", "G1")


def g2_request(connection, channel, request):
    plaintext = json.dumps(request, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    send_frame(
        connection,
        {
            "protocol": "RouteTrace-G1-G2-v1",
            "party": "G2",
            "type": "encrypted",
            "ciphertext": channel.encrypt(plaintext),
        },
    )
    envelope = recv_frame(connection)
    if envelope.get("party") != "G1" or envelope.get("type") != "encrypted":
        raise ConnectionError(envelope.get("message", "Invalid G1 response."))
    decrypted = channel.decrypt(envelope["ciphertext"])
    return json.loads(decrypted.decode("utf-8"))


def main():
    parser = argparse.ArgumentParser(description="Run the encrypted G2 RouteTrace TCP client.")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8765)
    parser.add_argument("target", nargs="?")
    parser.add_argument("--max-hops", type=int, default=20)
    parser.add_argument("--timeout", type=float, default=2.0)
    args = parser.parse_args()

    connection, channel = connect_g2(args.host, args.port)
    try:
        print(json.dumps(g2_request(connection, channel, {"type": "ping"}), ensure_ascii=False))
        if args.target:
            response = g2_request(
                connection,
                channel,
                {
                    "type": "trace",
                    "target": args.target,
                    "max_hops": args.max_hops,
                    "timeout": args.timeout,
                },
            )
            print(json.dumps(response, ensure_ascii=False, indent=2))
    finally:
        try:
            g2_request(connection, channel, {"type": "close"})
        except (ConnectionError, OSError, ValueError):
            pass
        connection.close()


if __name__ == "__main__":
    main()
