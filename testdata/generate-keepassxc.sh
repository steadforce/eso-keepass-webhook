#!/usr/bin/env bash
# Writes testdata/keepassxc31.kdbx with the command line of KeePassXC: a KDBX 3.1 database written by the
# program itself, as an independent check of the KDBX 3.1 path (attachments are stored base64-encoded and compressed).
# keepassxc-cli cannot choose the cipher or the key derivation function: it always writes KDBX 3.1 with AES-256 and
# AES-KDF. The other ciphers and key derivation functions are covered by generate.py (pykeepass).
#
# Run from the repository root; the password is a test value:
#
#     testdata/generate-keepassxc.sh
set -euo pipefail

out="$(pwd)/testdata"
docker run --rm -e "OWNER=$(id -u):$(id -g)" -u 0 -v "$out:/out" -w /out debian:trixie sh -c '
  set -eu
  apt-get update -qq > /dev/null
  apt-get install -y -qq --no-install-recommends keepassxc perl-base > /dev/null
  export QT_QPA_PLATFORM=offscreen
  db=/out/keepassxc31.kdbx
  rm -f "$db"
  # Not valid base64 and long enough to be compressed, and a text that looks like base64.
  perl -e "print \"\\x00\\xff binary \\x01\" x 300" > /tmp/blob.bin
  printf "YWJj" > /tmp/b64.txt
  printf "test-password\ntest-password\n" | keepassxc-cli db-create -q -p -t 100 "$db"
  printf "test-password\nkx-pass\n" | keepassxc-cli add -q -u kx-user -p --url https://kx.example --notes "kx notes" "$db" entry
  printf "test-password\n" | keepassxc-cli attachment-import -q "$db" entry blob.bin /tmp/blob.bin
  printf "test-password\n" | keepassxc-cli attachment-import -q "$db" entry b64.txt /tmp/b64.txt
  chown "$OWNER" "$db"
  chmod 644 "$db"
'
