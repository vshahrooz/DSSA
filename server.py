#nohup python3 server.py > output.log 2>&1 &
#tail -f output.log
#iptables -S
#tail -f output.log
#pgrep -af server.py
#pkill -f server.py

import socket
import json
import time
import hmac
import hashlib
import subprocess
import threading
import pyotp
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


# ================= CONFIG =================
AES_KEY_BASE = hashlib.sha256(b"my-secret-password").digest()
LISTEN_PORT = 62201

authorized = {}
seen_nonces = {}
NONCE_TTL = 120

lock = threading.Lock()


# ================= LOG =================
def log(tag, msg):
    print(f"[{tag}] {msg}", flush=True)


# ================= CONFIG LOADER =================
def load_config(path="/etc/totp-spa.conf"):
    cfg = {}
    try:
        with open(path) as f:
            for line in f:
                line = line.strip()
                if not line or line.startswith("#") or "=" not in line:
                    continue
                k, v = line.split("=", 1)
                cfg[k.strip()] = v.strip().strip('"')
    except Exception as e:
        log("CONFIG ERROR", str(e))
    return cfg


cfg = load_config()

TOTP_SECRET = cfg.get("SECRET", "")
OTP_VALID_SECONDS = int(cfg.get("OTP_VALID_SECONDS", 30))
PASSWORD = cfg.get("PASSWORD", "")

totp = pyotp.TOTP(TOTP_SECRET)


# ================= PORT SYNC =================
def get_current_port():
    try:
        with open("/tmp/current_totp_port", "r") as f:
            return int(f.read().strip())
    except Exception:
        return None


# ================= KEY DERIVATION =================
def derive_key(password, totp_code, nonce):
    base = f"{password}|{TOTP_SECRET}|{totp_code}|{nonce}".encode()
    return hashlib.sha256(base).digest()


# ================= NONCE CLEANER =================
def cleanup_nonces():
    while True:
        now = time.time()
        for k in list(seen_nonces.keys()):
            if now - seen_nonces[k] > NONCE_TTL:
                del seen_nonces[k]
        time.sleep(30)


threading.Thread(target=cleanup_nonces, daemon=True).start()


# ================= FIREWALL =================
def allow_ip(ip):

    port = get_current_port()
    if not port:
        log("ERROR", "No port found (/tmp/current_totp_port)")
        return

    with lock:

        if ip in authorized:
            log("INFO", f"Already authorized: {ip}")
            return

        log("FIREWALL", f"Allow {ip} -> {port}")

        result = subprocess.run([
            "iptables", "-I", "INPUT", "1",
            "-s", ip,
            "-p", "tcp",
            "--dport", str(port),
            "-j", "ACCEPT"
        ], capture_output=True, text=True)

        if result.returncode == 0:
            log("FIREWALL OK", f"Rule added {ip}:{port}")
        else:
            log("FIREWALL FAIL", result.stderr.strip())

        authorized[ip] = {
            "port": port,
            "time": time.time(),
            "connected": False
        }

        threading.Thread(
            target=monitor_connection,
            args=(ip, port),
            daemon=True
        ).start()


def remove_ip(ip):

    with lock:

        if ip not in authorized:
            return

        port = authorized[ip]["port"]

        log("FIREWALL", f"Remove {ip}:{port}")

        result = subprocess.run([
            "iptables", "-D", "INPUT",
            "-s", ip,
            "-p", "tcp",
            "--dport", str(port),
            "-j", "ACCEPT"
        ], capture_output=True, text=True)

        if result.returncode == 0:
            log("FIREWALL OK", f"Rule removed {ip}:{port}")
        else:
            log("FIREWALL FAIL", result.stderr.strip())

        authorized.pop(ip, None)


# ================= CONNECTION CHECK =================
def is_connected(ip, port):

    result = subprocess.run(
        ["ss", "-Htan", "state", "established"],
        capture_output=True,
        text=True
    )

    for line in result.stdout.splitlines():
        if str(port) in line and ip in line:
            return True

    return False


# ================= MONITOR =================
def monitor_connection(ip, session_port):

    start = time.time()

    while True:

        if ip not in authorized:
            return

        port = get_current_port()
        if session_port is None:
            session_port = port

        with lock:
            authorized[ip]["port"] = session_port

        if is_connected(ip, session_port):

            authorized[ip]["connected"] = True
            log("CONNECTED", f"{ip}:{session_port}")

            while ip in authorized and is_connected(ip, session_port):
                time.sleep(2)

            log("DISCONNECTED", f"{ip}:{session_port}")
            remove_ip(ip)
            return

        if not authorized[ip]["connected"] and time.time() - start > (OTP_VALID_SECONDS * 2):
            log("TIMEOUT", f"{ip}:{session_port}")
            remove_ip(ip)
            return

        time.sleep(1)


# ================= UDP SERVER =================
sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
sock.bind(("0.0.0.0", LISTEN_PORT))

log("START", f"SPA Server listening on {LISTEN_PORT}")


while True:
    data, addr = sock.recvfrom(4096)
    ip = addr[0]

    log("SPA", f"Packet from {ip} size={len(data)}")

    try:
        nonce = data[:12]

        # -------- AES --------
        try:
            plaintext = AESGCM(AES_KEY_BASE).decrypt(nonce, data[12:], None)
            log("AES", "decrypt OK")
        except Exception as e:
            log("AES FAIL", str(e))
            continue

        msg = json.loads(plaintext.decode())

        username = msg.get("username")
        totp_code = msg.get("totp")
        nonce_id = msg.get("nonce")
        ts = int(msg.get("timestamp", 0))
        signature = msg.get("hmac")

        log("MSG", f"user={username} ip={ip}")

        # -------- TIME CHECK --------
        if abs(time.time() - ts) > OTP_VALID_SECONDS:
            log("FAIL", "timestamp expired")
            continue

        # -------- TOTP CHECK --------
        if not totp.verify(totp_code):
            log("FAIL", "TOTP invalid")
            continue

        # -------- REPLAY --------
        if nonce_id in seen_nonces:
            log("FAIL", "replay detected")
            continue

        seen_nonces[nonce_id] = time.time()
        log("OK", "nonce accepted")

        # -------- HMAC --------
        key = derive_key(PASSWORD, totp_code, nonce_id)
        base = f"{username}|{totp_code}|{nonce_id}|{ts}".encode()

        expected = hmac.new(key, base, hashlib.sha256).hexdigest()

        if not hmac.compare_digest(expected, signature):
            log("FAIL", "HMAC mismatch")
            continue

        log("AUTH OK", f"{ip}")

        allow_ip(ip)

    except Exception as e:
        log("CRASH", str(e))