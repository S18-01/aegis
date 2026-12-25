"""Signed rule packs: only verified detectors reach a scanner.

A pack is a JSON file:
  {"format": "variantry-pack/v1", "rules": [...], "provenance": {...}}
where provenance records, per rule, the case it came from, who proposed it
(baseline or model:<name>), its gate verdict (pre/post hits, corpus noise) and
the eval metrics the pack was released with.

Signing:
  * CI: Sigstore keyless. `cosign sign-blob --bundle pack.sigstore.json pack.json`
    with the workflow's OIDC identity; verification pins that identity.
  * Local/dev: Ed25519 (`variantry pack keygen/sign`), detached `pack.sig`.

The scanner refuses a pack whose signature doesn't verify, unless run with
--allow-unsigned, which is loud and recorded in the SARIF run properties.
"""
from __future__ import annotations

import base64
import hashlib
import json
import shutil
import subprocess
from pathlib import Path

from .detector import validate_schema

FORMAT = "variantry-pack/v1"


class PackError(Exception):
    pass


def canonical(obj) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode()


def build(rules: list[dict], provenance: dict) -> dict:
    for r in rules:
        validate_schema(r)
    ids = [r["id"] for r in rules]
    if len(ids) != len(set(ids)):
        raise PackError("duplicate rule ids")
    pack = {"format": FORMAT, "rules": rules, "provenance": provenance}
    pack["digest"] = "sha256:" + hashlib.sha256(canonical({k: pack[k] for k in ("format", "rules", "provenance")})).hexdigest()
    return pack


def check_digest(pack: dict):
    if pack.get("format") != FORMAT:
        raise PackError(f"unknown pack format {pack.get('format')!r}")
    want = "sha256:" + hashlib.sha256(canonical({k: pack[k] for k in ("format", "rules", "provenance")})).hexdigest()
    if pack.get("digest") != want:
        raise PackError("pack digest does not match its contents")
    for r in pack["rules"]:
        validate_schema(r)


# ---- Ed25519 (dev) ----

def keygen(priv_path: str, pub_path: str):
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    k = Ed25519PrivateKey.generate()
    Path(priv_path).write_bytes(k.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                                serialization.NoEncryption()))
    Path(pub_path).write_bytes(k.public_key().public_bytes(serialization.Encoding.PEM,
                                                           serialization.PublicFormat.SubjectPublicKeyInfo))


def sign_ed25519(pack_path: str, priv_path: str) -> str:
    from cryptography.hazmat.primitives import serialization
    key = serialization.load_pem_private_key(Path(priv_path).read_bytes(), None)
    sig = key.sign(Path(pack_path).read_bytes())
    out = pack_path + ".sig"
    Path(out).write_text(base64.b64encode(sig).decode() + "\n")
    return out


def verify_ed25519(pack_path: str, sig_path: str, pub_path: str):
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives import serialization
    pub = serialization.load_pem_public_key(Path(pub_path).read_bytes())
    try:
        pub.verify(base64.b64decode(Path(sig_path).read_text().strip()), Path(pack_path).read_bytes())
    except (InvalidSignature, ValueError) as e:
        raise PackError("signature does not verify") from e


# ---- Sigstore (CI) ----

def verify_sigstore(pack_path: str, bundle: str, identity: str, issuer: str = "https://token.actions.githubusercontent.com"):
    if not shutil.which("cosign"):
        raise PackError("cosign not installed; cannot verify a Sigstore bundle")
    r = subprocess.run(["cosign", "verify-blob", "--bundle", bundle, "--certificate-identity", identity,
                        "--certificate-oidc-issuer", issuer, pack_path], capture_output=True, text=True)
    if r.returncode != 0:
        raise PackError("sigstore verification failed: " + (r.stderr.strip().splitlines() or ["?"])[-1])


def load_verified(pack_path: str, *, pub: str | None = None, sig: str | None = None, bundle: str | None = None,
                  identity: str | None = None, allow_unsigned: bool = False) -> tuple[dict, str]:
    """Returns (pack, how_verified). Raises PackError rather than return an unverified pack."""
    if bundle:
        if not identity:
            raise PackError("a Sigstore bundle needs --identity (the signer to pin)")
        verify_sigstore(pack_path, bundle, identity)
        how = f"sigstore:{identity}"
    elif pub:
        verify_ed25519(pack_path, sig or pack_path + ".sig", pub)
        how = "ed25519:" + hashlib.sha256(Path(pub).read_bytes()).hexdigest()[:16]
    elif allow_unsigned:
        how = "UNVERIFIED (--allow-unsigned)"
    else:
        raise PackError("refusing an unsigned pack: pass --pub/--sig or --bundle/--identity")
    pack = json.loads(Path(pack_path).read_text())
    check_digest(pack)
    return pack, how
