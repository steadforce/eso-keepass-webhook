#!/usr/bin/env bash
# Derives testdata/keepassxc41.kdbx from testdata/keepassxc4.kdbx with the command line of KeePassXC.
# KeePassXC writes KDBX 4.1 only when a database uses a 4.1 feature, otherwise it keeps 4.0. Moving an entry into
# another group records its previous parent group, which is such a feature. The entry is moved back, so the content
# is the same as in keepassxc4.kdbx; only the empty group "sub" is new.
#
# Run from the repository root; the password is a test value:
#
#     testdata/derive-keepassxc41.sh
set -euo pipefail

out="$(pwd)/testdata"
docker run --rm -e "OWNER=$(id -u):$(id -g)" -u 0 -v "$out:/out" -w /out debian:trixie sh -c '
  set -eu
  apt-get update -qq > /dev/null
  apt-get install -y -qq --no-install-recommends keepassxc > /dev/null
  export QT_QPA_PLATFORM=offscreen
  db=/out/keepassxc41.kdbx
  cp /out/keepassxc4.kdbx "$db"
  printf "test-password\n" | keepassxc-cli mkdir -q "$db" sub
  printf "test-password\n" | keepassxc-cli mv -q "$db" entry sub
  printf "test-password\n" | keepassxc-cli mv -q "$db" sub/entry /
  chown "$OWNER" "$db"
  chmod 644 "$db"
'
