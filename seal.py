"""Open the sealed credentials from the ASUS handover.

`secrets.sealed` (in the private repository juw12/asus-handover) is encrypted
with a key that exists in one place only: the Actions secret HANDOVER_KEY of
the small public repository juw12/handover-key. That repository holds no data.
Its workflow hands the key out wrapped for one RSA public key, so only the
computer holding the matching private key can use it:

  1. python seal.py keygen
         Makes a key pair in ~/.asus-handover/ and prints the PUBLIC half.
  2. gh workflow run wrap.yml -R juw12/handover-key -f public_key=<that line>
     gh run download -R juw12/handover-key -n wrapped-key      (after it finishes)
         Gives wrapped-key.txt, useless to anyone without your private key.
  3. gh release download handover-2026-11-27 -R juw12/asus-handover -p secrets.sealed
     python seal.py open secrets.sealed --wrapped wrapped-key.txt --out ~/asus-handover-secrets
         Writes the files, readable by you only.

Needs: pip install cryptography
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import io
import os
import stat
import sys
import tarfile
from pathlib import Path

from cryptography.fernet import Fernet
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa

KEY_FOLDER = Path.home() / ".asus-handover"
PRIVATE_KEY_FILE = KEY_FOLDER / "handover_private_key.pem"
OAEP = padding.OAEP(mgf=padding.MGF1(algorithm=hashes.SHA256()), algorithm=hashes.SHA256(), label=None)
PREFIX = "asus-handover-wrapped-key-1"


def public_key_id(public_der: bytes) -> str:
    return hashlib.sha256(public_der).hexdigest()[:12]


def keygen(arguments: argparse.Namespace) -> None:
    private_file = Path(arguments.private_key).expanduser()
    if private_file.exists() and not arguments.force:
        sys.exit(f"{private_file} already exists. Use --force to replace it.")
    private_file.parent.mkdir(parents=True, exist_ok=True)
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=3072)
    private_file.write_bytes(
        private_key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    try:
        os.chmod(private_file, stat.S_IRUSR | stat.S_IWUSR)
    except OSError:
        pass
    public_der = private_key.public_key().public_bytes(
        serialization.Encoding.DER,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    print(f"Private key kept at {private_file} (never share it).", file=sys.stderr)
    print(f"Key id: {public_key_id(public_der)}", file=sys.stderr)
    print("Public key (paste this as public_key):", file=sys.stderr)
    print(base64.b64encode(public_der).decode("ascii"))


def wrap(arguments: argparse.Namespace) -> None:
    """Runs on GitHub: wrap HANDOVER_KEY for one public key. Prints nothing secret."""
    handover_key = os.environ.get("HANDOVER_KEY", "").strip().encode("ascii")
    if not handover_key:
        sys.exit("HANDOVER_KEY is not set.")
    Fernet(handover_key)  # refuses anything that is not a valid key

    public_der = base64.b64decode(arguments.public_key.strip(), validate=True)
    public_key = serialization.load_der_public_key(public_der)
    if not isinstance(public_key, rsa.RSAPublicKey) or public_key.key_size < 3072:
        sys.exit("public_key must be an RSA key of 3072 bits or more, made by `seal.py keygen`.")

    wrapped = base64.b64encode(public_key.encrypt(handover_key, OAEP)).decode("ascii")
    line = f"{PREFIX}:{public_key_id(public_der)}:{wrapped}"
    Path(arguments.out).write_text(line + "\n", encoding="ascii")
    print(f"Wrapped for key {public_key_id(public_der)} -> {arguments.out}")


def open_sealed(arguments: argparse.Namespace) -> None:
    wrapped_text = arguments.wrapped
    if Path(wrapped_text).expanduser().exists():
        wrapped_text = Path(wrapped_text).expanduser().read_text(encoding="ascii")
    prefix, _key_id, wrapped = wrapped_text.strip().split(":", 2)
    if prefix != PREFIX:
        sys.exit("That is not a wrapped key made by the wrap workflow.")

    private_key = serialization.load_pem_private_key(
        Path(arguments.private_key).expanduser().read_bytes(), password=None
    )
    handover_key = private_key.decrypt(base64.b64decode(wrapped), OAEP)
    payload = Fernet(handover_key).decrypt(Path(arguments.sealed).expanduser().read_bytes())
    checksum = hashlib.sha256(payload).hexdigest()

    if arguments.check_only:
        with tarfile.open(fileobj=io.BytesIO(payload)) as archive:
            names = archive.getnames()
        print(f"OK: {len(names)} entries, checksum {checksum}")
        return

    out_folder = Path(arguments.out).expanduser()
    out_folder.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(out_folder, stat.S_IRWXU)
    except OSError:
        pass
    with tarfile.open(fileobj=io.BytesIO(payload)) as archive:
        for member in archive.getmembers():
            target = (out_folder / member.name).resolve()
            if not member.isfile() or out_folder.resolve() not in target.parents:
                continue
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(archive.extractfile(member).read())
            try:
                os.chmod(target, stat.S_IRUSR | stat.S_IWUSR)
            except OSError:
                pass
            print(f"wrote {target}")
    print(f"checksum {checksum}")
    print("Read README.txt in that folder first. Nothing was printed from inside the files.")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    commands = parser.add_subparsers(dest="command", required=True)

    keygen_parser = commands.add_parser("keygen", help="make a key pair on the computer that will read the credentials")
    keygen_parser.add_argument("--private-key", default=str(PRIVATE_KEY_FILE))
    keygen_parser.add_argument("--force", action="store_true")
    keygen_parser.set_defaults(run=keygen)

    wrap_parser = commands.add_parser("wrap", help="(GitHub Actions) wrap HANDOVER_KEY for one public key")
    wrap_parser.add_argument("--public-key", required=True)
    wrap_parser.add_argument("--out", default="wrapped-key.txt")
    wrap_parser.set_defaults(run=wrap)

    open_parser = commands.add_parser("open", help="open secrets.sealed with a wrapped key and your private key")
    open_parser.add_argument("sealed")
    open_parser.add_argument("--wrapped", required=True, help="wrapped-key.txt, or its one line")
    open_parser.add_argument("--private-key", default=str(PRIVATE_KEY_FILE))
    open_parser.add_argument("--out", default=str(Path.home() / "asus-handover-secrets"))
    open_parser.add_argument("--check-only", action="store_true", help="verify without writing any file")
    open_parser.set_defaults(run=open_sealed)

    arguments = parser.parse_args()
    arguments.run(arguments)


if __name__ == "__main__":
    main()
