import base64
import secrets
import struct

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.hazmat.primitives.kdf.hkdf import HKDF


PROTOCOL_INFO = b"RouteTrace-G1-G2-socket-v1"


def public_key_bytes(private_key):
    public_key = private_key.public_key()
    return base64.b64encode(
        public_key.public_bytes(
            serialization.Encoding.Raw,
            serialization.PublicFormat.Raw,
        )
    ).decode("ascii")


def derive_session_key(private_key, peer_public_key_b64):
    peer_bytes = base64.b64decode(peer_public_key_b64, validate=True)
    peer_key = X25519PublicKey.from_public_bytes(peer_bytes)
    shared_secret = private_key.exchange(peer_key)
    return HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=None,
        info=PROTOCOL_INFO,
    ).derive(shared_secret)


class EncryptedChannel:
    def __init__(self, key, sender, receiver):
        self.cipher = ChaCha20Poly1305(key)
        self.sender = sender
        self.receiver = receiver
        self._send_counter = 0
        self._receive_counter = 0

    def _nonce(self, counter):
        return struct.pack(">QI", 0, counter)

    def encrypt(self, plaintext):
        nonce = self._nonce(self._send_counter)
        associated_data = b"G1:G2"
        encrypted = self.cipher.encrypt(nonce, plaintext, associated_data)
        self._send_counter += 1
        return nonce.hex() + "." + base64.b64encode(encrypted).decode("ascii")

    def decrypt(self, ciphertext):
        nonce_hex, encrypted_b64 = ciphertext.rsplit(".", 1)
        nonce = bytes.fromhex(nonce_hex)
        if nonce != self._nonce(self._receive_counter):
            raise ValueError("Unexpected encrypted message nonce.")
        encrypted = base64.b64decode(encrypted_b64, validate=True)
        associated_data = b"G1:G2"
        plaintext = self.cipher.decrypt(nonce, encrypted, associated_data)
        self._receive_counter += 1
        return plaintext


def new_private_key():
    return X25519PrivateKey.generate()
