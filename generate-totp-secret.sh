#!/bin/bash

SECRET=$(openssl rand 16 | base32 | tr -d '=' | tr -d '\n')

echo "Generated Base32 Secret:"
echo "$SECRET"

SERVICE="MySSH"
USER="user"

OTP_URI="otpauth://totp/${SERVICE}:${USER}?secret=${SECRET}&issuer=${SERVICE}"

echo
echo "OTP URI for Google Authenticator:"
echo "$OTP_URI"

echo
echo "QR Code:"
qrencode -t ANSIUTF8 "$OTP_URI"

echo
echo "Backup Secret:"
echo "$SECRET"