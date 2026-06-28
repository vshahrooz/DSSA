# Dynamic Secure SPA Architecture (DSSA)

A research project that enhances SSH security using **Single Packet Authorization (SPA)**, **AES-GCM authenticated encryption**, **HMAC-SHA256**, **Time-based One-Time Password (TOTP)**, and **dynamic firewall rules**.

---

## Overview

DSSA is a multi-layer security framework designed to protect SSH services from common network attacks. Instead of exposing the SSH service to the network at all times, access is granted only after the client sends a valid encrypted SPA packet.

After successful authentication, the server temporarily opens access to a dynamically generated SSH port. Once the session expires, the firewall rule is automatically removed, making the service inaccessible again.

---

## Features

* Single Packet Authorization (SPA)
* Dynamic SSH Port Generation using TOTP
* AES-GCM Authenticated Encryption
* HMAC-SHA256 Integrity Verification
* Replay Attack Protection (Nonce + Timestamp)
* Automatic Firewall Rule Management (iptables)
* Dynamic Port Forwarding using socat
* Hidden SSH Service
* Multi-Layer Security Architecture

---

## Repository Structure

```text
.
├── client.py
├── server.py
├── start-ssh-totp.sh
├── generate-totp-secret.sh
├── config.json
├── requirements.txt
└── README.md
```

---

## Requirements

### Operating System

* Ubuntu 22.04 LTS or newer
* Linux with iptables support

### Software

* Python 3.10+
* OpenSSH Server
* iptables
* socat
* qrencode (optional, for QR code generation)

### Python Packages

Install the required packages:

```bash
pip install -r requirements.txt
```

Or install manually:

```bash
pip install cryptography pyotp
```

---

## Installation

Clone the repository:

```bash
git clone https://github.com/<YOUR_USERNAME>/DSSA.git

cd DSSA
```

(Optional) Create a virtual environment:

```bash
python3 -m venv venv

source venv/bin/activate
```

Install dependencies:

```bash
pip install -r requirements.txt
```

---

## Generate a TOTP Secret

Generate a new shared secret:

```bash
chmod +x generate-totp-secret.sh

./generate-totp-secret.sh
```

Scan the generated QR code using Google Authenticator or any RFC6238-compatible authenticator application.

Update the generated secret in both the client and server configuration files.

---

## Start the Server

Run the SPA server:

```bash
python3 server.py
```

The server will:

* Listen for incoming SPA packets
* Verify HMAC
* Decrypt the packet using AES-GCM
* Validate the timestamp and nonce
* Create a temporary firewall rule
* Allow SSH access for authorized clients

---

## Start Dynamic SSH Port Service

Start the dynamic SSH forwarding service:

```bash
chmod +x start-ssh-totp.sh

sudo ./start-ssh-totp.sh
```

This script continuously generates a TOTP-based SSH port and forwards it to the local SSH service using **socat**.

---

## Run the Client

Execute the client:

```bash
python3 client.py
```

The client automatically:

1. Generates the current TOTP.
2. Creates a unique nonce.
3. Adds the current timestamp.
4. Encrypts the payload using AES-GCM.
5. Calculates HMAC-SHA256.
6. Sends the SPA packet to the server.

---

## Connect to SSH

After successful authentication, connect using the generated dynamic port:

```bash
ssh username@SERVER_IP -p <dynamic_port>
```

---

## Security Workflow

```
Client
   │
Generate SPA Packet
   │
AES-GCM Encryption
   │
HMAC Generation
   │
UDP Transmission
   │
Server Verification
   │
Firewall Rule Added
   │
Dynamic SSH Port Opened
   │
SSH Connection Established
```

---

## Security Mechanisms

* AES-GCM for authenticated encryption
* HMAC-SHA256 for integrity verification
* Nonce to prevent replay attacks
* Timestamp validation
* Dynamic TOTP-based SSH port
* Temporary iptables rules
* Automatic firewall cleanup after expiration

---

## Example

Start the server:

```bash
python3 server.py
```

Start the dynamic SSH service:

```bash
sudo ./start-ssh-totp.sh
```

Run the client:

```bash
python3 client.py
```

Connect via SSH:

```bash
ssh user@SERVER_IP -p <dynamic_port>
```

---

## Future Improvements

* Multi-user authentication
* IPv6 support
* Docker deployment
* Kubernetes integration
* Web management interface
* Mobile client
* SIEM integration

---

## License

This project was developed for academic and research purposes.

---

