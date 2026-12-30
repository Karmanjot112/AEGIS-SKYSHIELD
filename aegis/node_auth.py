"""HMAC signing helper for Master/Slave heartbeat requests."""
import hashlib
import hmac
import time
import secrets

def sign_heartbeat(node_id: str, body: bytes, secret: str, timestamp=None, nonce=None):
    if len(secret) < 32:
        raise ValueError("Node shared secret must be at least 32 characters")
    timestamp = str(int(time.time()) if timestamp is None else timestamp)
    nonce = secrets.token_hex(16) if nonce is None else nonce
    message = timestamp.encode() + b"\n" + nonce.encode() + b"\n" + node_id.encode() + b"\n" + body
    signature = hmac.new(secret.encode(), message, hashlib.sha256).hexdigest()
    return {
        "X-Aegis-Node-ID": node_id,
        "X-Aegis-Node-Timestamp": timestamp,
        "X-Aegis-Node-Nonce": nonce,
        "X-Aegis-Node-Signature": signature,
    }
