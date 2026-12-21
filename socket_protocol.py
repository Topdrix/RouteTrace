import json
import socket
import struct


MAX_FRAME_SIZE = 1024 * 1024


def recv_exact(connection, size):
    chunks = []
    remaining = size
    while remaining:
        chunk = connection.recv(remaining)
        if not chunk:
            raise ConnectionError("The socket closed before the complete frame arrived.")
        chunks.append(chunk)
        remaining -= len(chunk)
    return b"".join(chunks)


def send_frame(connection, payload):
    data = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    if len(data) > MAX_FRAME_SIZE:
        raise ValueError("Protocol frame exceeds the maximum size.")
    connection.sendall(struct.pack(">I", len(data)) + data)


def recv_frame(connection):
    header = recv_exact(connection, 4)
    size = struct.unpack(">I", header)[0]
    if size == 0 or size > MAX_FRAME_SIZE:
        raise ValueError("Invalid protocol frame size.")
    return json.loads(recv_exact(connection, size).decode("utf-8"))


def create_tcp_connection(host, port, timeout=10):
    connection = socket.create_connection((host, port), timeout=timeout)
    connection.settimeout(timeout)
    return connection
