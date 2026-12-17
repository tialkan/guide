#!/usr/bin/env python3
"""Independent (second-profile) verifier for GUIDE protocol v1 test vectors.

Uses pyca/cryptography (OpenSSL backend) instead of RustCrypto. Re-derives the
plaintext, re-encrypts every chunk with the test DEK and compares SHA-256 with
the envelope's cipherHashes; unwraps the DEK with RSA-OAEP-SHA256; opens the
manifest; checks envelope hash and Ed25519 signature.

Usage: python3 docs/crypto/verify_vectors.py crates/guide-crypto/tests/vectors
JCS note: vectors contain only ASCII-safe strings/integers, for which
json.dumps(sort_keys, compact, ensure_ascii=False) equals RFC 8785 output.
"""
import base64, hashlib, json, sys
from pathlib import Path
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

CHUNK = 1_048_576
ub = lambda s: base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))
b64 = lambda b: base64.urlsafe_b64encode(b).rstrip(b"=").decode()
jcs = lambda v: json.dumps(v, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()
sha = lambda b: hashlib.sha256(b).digest()


def check(path, keys):
    v = json.loads(path.read_text())
    env, body = v["envelope"], v["envelope"]["body"]
    hdr, size = body["header"], v["sizeBytes"]
    assert b64(sha(jcs(body))) == env["envelopeHash"], "envelopeHash"
    spub = Ed25519PrivateKey.from_private_bytes(ub(keys["sender"]["signSeed"])).public_key()
    assert b64(spub.public_bytes_raw()) == v["senderSignPublicKey"]
    spub.verify(ub(env["signature"]), jcs({"kind": "guide.envelope.v1", "envelopeHash": env["envelopeHash"]}))
    rk = serialization.load_der_private_key(ub(keys["recipient"]["wrapPkcs8"]), None)
    assert rk.key_size == 3072
    oaep = padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None)
    dek = rk.decrypt(ub(body["wrappedKey"]), oaep)
    assert dek == ub(v["testDek"])
    aes, prefix = AESGCM(dek), ub(hdr["noncePrefix"])
    assert len(prefix) == 8
    nonce = lambda i: prefix + i.to_bytes(4, "big")
    aad = lambda i, n: jcs({"header": hdr, "index": i, "plainLength": n})
    sm = ub(body["sealedManifest"])
    man_bytes = aes.decrypt(nonce(0), sm, aad(0, len(sm) - 16))
    man = json.loads(man_bytes)
    assert jcs(man) == man_bytes and man["fileName"] == v["fileName"]
    data = bytes(i % 251 for i in range(size))
    n = -(-size // CHUNK)
    assert hdr["chunkCount"] == n == len(body["cipherHashes"]) == len(man["plainHashes"])
    for i in range(1, n + 1):
        p = data[(i - 1) * CHUNK : i * CHUNK]
        c = aes.encrypt(nonce(i), p, aad(i, len(p)))
        assert b64(sha(c)) == body["cipherHashes"][i - 1], f"cipherHash {i}"
        assert b64(sha(p)) == man["plainHashes"][i - 1]
        if v["sealedChunks"] is not None:
            assert b64(c) == v["sealedChunks"][i - 1]
    if v.get("aad1"):
        assert aad(1, min(size, CHUNK)).decode() == v["aad1"]
    assert b64(sha(data)) == man["fileHash"]
    print(f"OK {path.name}: size={size} chunks={n}")


def main():
    d = Path(sys.argv[1])
    keys = json.loads((d / "test_keys.json").read_text())
    names = ["empty", "one-byte", "full-chunk", "short-last"]
    for name in names:
        check(d / f"{name}.json", keys)
    print(f"ALL {len(names)} VECTORS VERIFIED")


if __name__ == "__main__":
    main()
