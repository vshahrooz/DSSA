import socket
import json
import time
import uuid
import hmac
import hashlib
import sys
import pyotp
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
import os
import getpass

SERVER_IP = sys.argv[1]
PORT = 62201

AES_KEY_BASE = hashlib.sha256(b"my-secret-password").digest()
TOTP_SECRET = "WRWD4F4SCAIWRHIQRPC57R6H34"  #oathtool --totp -v #python3 -c "import pyotp; print(pyotp.random_base32())"

PASSWORD = getpass.getpass("Enter passphrase: ")

totp = pyotp.TOTP(TOTP_SECRET)

# ===== DATA =====
username = "root"
totp_code = totp.now()
nonce_id = uuid.uuid4().hex
ts = int(time.time())

# ===== KEY DERIVATION =====
def derive_key(password, totp_code, nonce):
    base = f"{password}|{TOTP_SECRET}|{totp_code}|{nonce}".encode()
    return hashlib.sha256(base).digest()

hmac_key = derive_key(PASSWORD, totp_code, nonce_id)

# ===== PAYLOAD =====
base = f"{username}|{totp_code}|{nonce_id}|{ts}".encode()

signature = hmac.new(
    hmac_key,
    base,
    hashlib.sha256
).hexdigest()

msg = {
    "username": username,
    "totp": totp_code,
    "nonce": nonce_id,
    "timestamp": ts,
    "hmac": signature
}

plaintext = json.dumps(msg).encode()

# ===== AES ENCRYPT =====
aesgcm = AESGCM(AES_KEY_BASE)
nonce = os.urandom(12)

packet = nonce + aesgcm.encrypt(nonce, plaintext, None)

sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
sock.sendto(packet, (SERVER_IP, PORT))

print("[+] SPA packet sent")