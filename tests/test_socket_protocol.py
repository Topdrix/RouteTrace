import base64
import json
import socket
import unittest

from cryptography.hazmat.primitives import serialization

from socket_encryption import EncryptedChannel, derive_session_key, new_private_key
from socket_protocol import recv_frame, send_frame


class SocketProtocolTests(unittest.TestCase):
    def test_frame_round_trip(self):
        left, right = socket.socketpair()
        try:
            send_frame(left, {"protocol": "RouteTrace-G1-G2-v1", "value": "עברית"})
            self.assertEqual(
                recv_frame(right),
                {"protocol": "RouteTrace-G1-G2-v1", "value": "עברית"},
            )
        finally:
            left.close()
            right.close()

    def test_encrypted_channel_round_trip(self):
        g1_private = new_private_key()
        g2_private = new_private_key()
        g1_public = g1_private.public_key()

        g1_key = derive_session_key(
            g1_private,
            base64.b64encode(
                g2_private.public_key().public_bytes(
                    serialization.Encoding.Raw,
                    serialization.PublicFormat.Raw,
                )
            ).decode("ascii"),
        )
        g2_key = derive_session_key(
            g2_private,
            base64.b64encode(
                g1_public.public_bytes(
                    serialization.Encoding.Raw,
                    serialization.PublicFormat.Raw,
                )
            ).decode("ascii"),
        )

        g1_channel = EncryptedChannel(g1_key, "G1", "G2")
        g2_channel = EncryptedChannel(g2_key, "G2", "G1")
        ciphertext = g1_channel.encrypt(b'{"type":"ping"}')
        decrypted = g2_channel.decrypt(ciphertext)
        self.assertEqual(json.loads(decrypted), {"type": "ping"})


if __name__ == "__main__":
    unittest.main()
