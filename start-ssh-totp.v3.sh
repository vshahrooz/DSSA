#!/bin/bash
#chmod +x script.sh
#nohup ./script.sh > /dev/null 2>&1 &
# ====== Initial configuration ======
SECRET="WRWD4F4SCAIWRHIQRPC57R6H34"
OTP_DIGITS=6
OTP_VALID_SECONDS=30       # Maximum wait time for each port (in seconds)
TOTP_SSH_PORT=2222         # Internal sshd port listening only on localhost

# ====== New variables ======
PREFIX="0"                # If "0" or empty, default behavior (last 5 digits); otherwise up to 4-digit prefix
EXCLUDE=""  # Ports or ranges to exclude (comma-separated) 3389,6655,1000-1500

# ====== Check for required commands ======
for cmd in oathtool socat lsof ss; do
  command -v $cmd >/dev/null 2>&1 || { echo >&2 "install $cmd"; exit 1; }
done

echo "[+] Preparing SSH for TOTP-based access..."

# ====== SSH configuration ======
SSH_CONFIG="/etc/ssh/sshd_config"
cp "$SSH_CONFIG" "${SSH_CONFIG}.bak"

# Update sshd port and restrict listening to localhost
sed -i "s/^#*Port .*/Port ${TOTP_SSH_PORT}/" "$SSH_CONFIG"
if ! grep -q "^ListenAddress 127.0.0.1" "$SSH_CONFIG"; then
  sed -i "/^Port /a ListenAddress 127.0.0.1" "$SSH_CONFIG"
fi

systemctl daemon-reload
systemctl restart ssh.socket || echo "ssh.socket not active, continuing..."
systemctl restart ssh || systemctl restart sshd

# ====== Generate OTP function ======
generate_otp() {
  oathtool --totp -b --digits=$OTP_DIGITS "$SECRET"
}

# ====== Check if a port is in the EXCLUDE list ======
port_is_excluded() {
  local p=$1
  IFS=',' read -ra items <<< "$EXCLUDE"
  for it in "${items[@]}"; do
    if [[ $it == *-* ]]; then
      IFS='-' read -r lo hi <<< "$it"
      if (( p>=lo && p<=hi )); then
        return 0
      fi
    else
      if (( p == it )); then
        return 0
      fi
    fi
  done
  return 1
}

# ====== Main loop ======
DEFAULT_KEEP=$(( OTP_DIGITS - 1 ))  # Default number of OTP digits to keep (5)

while true; do
  OTP=$(generate_otp)
  
  # ==== Select port based on PREFIX ====
  if [[ -z $PREFIX || $PREFIX == "0" ]]; then
    # Default behavior: use last 5 digits (drop first digit)
    PORT=${OTP:1}
  else
    L=${#PREFIX}
    # Only 1-4 digits allowed
    if (( L < 1 || L > 4 )); then
      echo "[-] Invalid PREFIX length: $L (must be 1–4)"; exit 1
    fi
    KEEP=$(( DEFAULT_KEEP - L ))
    if (( KEEP <= 0 )); then
      # Only the PREFIX itself
      PORT="$PREFIX"
    else
      LAST="${OTP: -$KEEP}"
      PORT="${PREFIX}${LAST}"
	  
    fi
  fi
	echo "$PORT" > /tmp/current_totp_port.tmp
	mv /tmp/current_totp_port.tmp /tmp/current_totp_port
  # ==== Validate port range ====
  if (( PORT < 1025 || PORT > 65535 )); then
    echo "[-] Skipped (port out of range): $PORT"
    sleep "$OTP_VALID_SECONDS"
    continue
  fi

  # ==== Check EXCLUDE list ====
  if [[ -n $EXCLUDE ]] && port_is_excluded "$PORT"; then
    echo "[-] Port $PORT is excluded by EXCLUDE list, skipping..."
    sleep "$OTP_VALID_SECONDS"
    continue
  fi

  # ==== Check if port is already in use ====
  if lsof -i TCP:$PORT >/dev/null 2>&1; then
    echo "[-] Port $PORT already in use, skipping..."
    sleep "$OTP_VALID_SECONDS"
    continue
  fi

  echo "[+] TOTP: $PORT → Waiting for a single SSH connection (30 seconds timeout)…"

  # ==== Start socat with intelligent timeout ====
  socat TCP-LISTEN:$PORT,reuseaddr,fork TCP:127.0.0.1:$TOTP_SSH_PORT &
  SOCAT_PID=$!

  # Wait for initial connection
  sleep $OTP_VALID_SECONDS
  
  # Check if connection is established
  if ss -tn "( sport = :$PORT )" state established | grep -q .; then
    echo "[+] SSH connection established on port $PORT, keeping listener active..."
    
    # Monitor connection until it's closed
    while ss -tn "( sport = :$PORT )" state established | grep -q .; do
      sleep 1
    done
    
    echo "[*] SSH connection closed on port $PORT"
  else
    echo "[-] No connection in ${OTP_VALID_SECONDS}s, killing listener on port $PORT…"
  fi
  
  # Kill socat if it's still running
  if kill -0 $SOCAT_PID 2>/dev/null; then
    kill $SOCAT_PID
  fi

  echo "[*] Session on port $PORT ended. Generating next OTP…"
done