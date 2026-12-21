"""Writes the KeePass databases of the Go tests with pykeepass (an independent KeePass implementation).

Run in a throwaway environment, the output is committed:

    docker run --rm -v "$PWD/testdata:/out" -w /out python:3.13-slim sh -c \
      'pip install -q pykeepass && python generate.py /out'

All passwords and keys in this folder are test values.
"""

import hashlib
import os
import sys
from pathlib import Path

from pykeepass import PyKeePass, create_database

PASSWORD = "test-password"
CERT = b"\x30\x82\x01\x0a\xff binary certificate"
ARGON2ID = bytes.fromhex("9e298b1956db4773b23dfc3ec6f0a1e6")
UNKNOWN_KDF = bytes.fromhex("00112233445566778899aabbccddeeff")
# IV lengths of the ciphers of KDBX 4 (pykeepass names them aes256, twofish and chacha20)
CIPHERS = {"twofish": 16, "chacha20": 12}


def cheap_kdf(kp: PyKeePass) -> None:
    """Keep the tests fast: 8 MiB and 2 iterations instead of the 64 MiB default."""
    params = kp.kdbx.header.value.dynamic_header.kdf_parameters.data.dict
    params["M"].value = 8 * 1024 * 1024
    params["I"].value = 2


def base(path: Path, **credentials: str | None) -> PyKeePass:
    kp = create_database(str(path), **credentials)
    cheap_kdf(kp)
    return kp


def main(out: Path) -> None:
    keyfile = out / "keyed.key"
    keyfile.write_bytes(os.urandom(64))

    def main_db(path: Path, extra: str | None = None) -> None:
        kp = base(path, password=PASSWORD)
        kp.add_entry(kp.root_group, "top", "top-user", "top-pass")
        apps = kp.add_group(kp.root_group, "apps")
        postgres = kp.add_group(apps, "postgres")
        entry = kp.add_entry(postgres, "admin", "pgadmin", "pg-pass", url="postgres://db")
        entry.set_custom_property("API KEY", "abc 123", protect=True)
        entry.add_attachment(kp.add_binary(CERT), "tls.crt")
        admin = entry.uuid.hex.upper()
        clone = kp.add_entry(postgres, "clone", f"{{REF:U@I:{admin}}}", f"{{REF:P@I:{admin}}}")
        clone.notes = "literal {REF:not a reference}"
        kp.add_entry(postgres, "chained", "c", f"{{REF:P@I:{clone.uuid.hex.upper()}}}")
        kp.add_entry(postgres, "broken", "b", "{REF:P@I:00000000000000000000000000000000}")
        kp.add_entry(postgres, "by-title", "{REF:U@T:admin}", "{REF:P@T:admin}")
        clash = kp.add_entry(apps, "clash", "x", "y")
        clash.set_custom_property("config", "field")
        clash.add_attachment(kp.add_binary(b"attachment"), "config")
        # A custom field named like a standard one: the API returns it, references use the standard field
        shadow = kp.add_entry(apps, "shadow", "su", "std-pw")
        shadow.set_custom_property("password", "custom-pw")
        kp.add_entry(apps, "shadow-ref", "{REF:U@T:shadow}", "{REF:P@T:shadow}")
        # Attachments that are valid base64: KDBX 4 stores them as they are
        text = kp.add_entry(apps, "text", "u", "p")
        text.add_attachment(kp.add_binary(b"YWJj"), "plain.txt")
        text.add_attachment(kp.add_binary(b"YWJjZA=="), "padded.txt")
        kp.add_entry(apps, "twice", "a", "1")
        kp.add_entry(apps, "twice", "b", "2", force_creation=True)
        kp.add_group(kp.root_group, "same")
        kp.add_group(kp.root_group, "same")
        if extra:
            kp.add_entry(kp.root_group, extra, "user", "new-pass")
        kp.save()

    main_db(out / "main.kdbx")
    main_db(out / "main-with-new.kdbx", "new")
    main_db(out / "main-with-after-fix.kdbx", "after-fix")

    kp = base(out / "keyed.kdbx", password="file-password", keyfile=str(keyfile))
    kp.add_entry(kp.root_group, "entry", "user", "pass")
    kp.save()

    kp = base(out / "keyonly.kdbx", password=None, keyfile=str(keyfile))
    kp.add_entry(kp.root_group, "entry", "user", "key-only-pass")
    kp.save()

    kp = base(out / "argon2id.kdbx", password=PASSWORD)
    kp.kdbx.header.value.dynamic_header.kdf_parameters.data.dict["$UUID"].value = ARGON2ID
    kp.add_entry(kp.root_group, "entry", "user", "pass")
    kp.save()


def write_unknown_kdf(source: Path, target: Path) -> None:
    """Copy a KDBX 4 database and replace the key derivation function ID by an unknown one.

    pykeepass cannot save such a file, so the header is patched: the SHA-256 of the header follows it and is
    recomputed. The database does not open anywhere; a reader has to refuse it as an unknown key derivation function.
    """
    data = bytearray(source.read_bytes())
    pos = 12  # signature, version
    while True:
        field_id = data[pos]
        size = int.from_bytes(data[pos + 1 : pos + 5], "little")
        pos += 5 + size
        if field_id == 0:
            break
    assert data.count(ARGON2ID) == 1, "the KDF ID has to occur exactly once in the header"
    data[data.index(ARGON2ID) : data.index(ARGON2ID) + 16] = UNKNOWN_KDF
    data[pos : pos + 32] = hashlib.sha256(bytes(data[:pos])).digest()
    target.write_bytes(bytes(data))


def ciphers(out: Path) -> None:
    """One database per cipher other than AES-256, to prove that the Go library reads what pykeepass writes."""
    for name, iv_length in CIPHERS.items():
        kp = base(out / f"{name}.kdbx", password=PASSWORD)
        header = kp.kdbx.header.value.dynamic_header
        header.cipher_id.data = name
        header.encryption_iv.data = os.urandom(iv_length)
        entry = kp.add_entry(kp.root_group, "entry", "user", f"{name}-pass")
        entry.set_custom_property("secret", f"{name}-secret", protect=True)
        entry.add_attachment(kp.add_binary(f"{name} attachment".encode()), "note.txt")
        kp.save()

    write_unknown_kdf(out / "argon2id.kdbx", out / "unknown-kdf.kdbx")


def main_all(out: Path) -> None:
    main(out)
    ciphers(out)


if __name__ == "__main__":
    main_all(Path(sys.argv[1]))
