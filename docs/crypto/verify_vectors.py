#!/usr/bin/env python3
"""Independent (second-profile) verifier for GUIDE protocol v1 test vectors.

Uses pyca/cryptography (OpenSSL backend) instead of RustCrypto. Re-derives the
plaintext, re-encrypts every chunk with the test DEK and compares SHA-256 with
the envelope's cipherHashes; unwraps the DEK with RSA-OAEP-SHA256; opens the
manifest; checks envelope hash and Ed25519 signature. Messages, delivery receipts
and enrollment signatures are checked the same way, and every tampered message of
message-negative.json has to be refused for the reason written there.

Usage: python3 docs/crypto/verify_vectors.py crates/guide-crypto/tests/vectors
JCS note: vectors contain only ASCII keys, integers and strings without control
characters other than \\n and \\t, for which json.dumps(sort_keys, compact,
ensure_ascii=False) equals RFC 8785 output.
"""
import base64, hashlib, json, sys
from pathlib import Path
from uuid import UUID
from cryptography.exceptions import InvalidSignature, InvalidTag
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


OAEP = padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None)


class Refused(Exception):
    """Carries the error name used in the vectors."""


def signing_key(keys, name):
    return Ed25519PrivateKey.from_private_bytes(ub(keys[name]["signSeed"]))


def open_message(m, sender, keys, key, device):
    """Verify and decrypt as docs/crypto/protocol.md describes; returns (key, plain bytes)."""
    body, hdr = m["body"], m["body"]["header"]
    if hdr["protocol"] != 1:
        raise Refused("UnsupportedVersion")
    if b64(sha(jcs(body))) != m["messageHash"]:
        raise Refused("EnvelopeHash")
    try:
        sender.verify(ub(m["signature"]), jcs({"kind": "guide.message.v1", "messageHash": m["messageHash"]}))
    except InvalidSignature:
        raise Refused("Signature")
    ids = [UUID(r["deviceId"]).bytes for r in body["recipients"]]
    if ids != sorted(set(ids)):
        raise Refused('Shape("recipients not sorted/unique")')
    mine = [r for r in body["recipients"] if r["deviceId"] == device]
    if not mine:
        raise Refused("WrongRecipient")
    rk = serialization.load_der_private_key(ub(keys[key]["wrapPkcs8"]), None)
    try:
        k = rk.decrypt(ub(mine[0]["wrappedKey"]), OAEP)
    except ValueError:
        raise Refused("Unwrap")
    nonce = ub(body["nonce"])
    assert len(nonce) == 12 and len(k) == 32
    try:
        return k, AESGCM(k).decrypt(nonce, ub(body["ciphertext"]), jcs(hdr))
    except InvalidTag:
        raise Refused("Decrypt")


def check_message(path, keys):
    v = json.loads(path.read_text())
    m = v["sealed"]
    sender = signing_key(keys, "sender").public_key()
    assert b64(sender.public_bytes_raw()) == v["senderSignPublicKey"]
    assert jcs(m["body"]["header"]).decode() == v["aad"]
    assert [r["deviceId"] for r in m["body"]["recipients"]] == [r["deviceId"] for r in v["recipients"]]
    for r in v["recipients"]:
        k, plain = open_message(m, sender, keys, r["key"], r["deviceId"])
        assert k == ub(v["testKey"])
        assert plain == jcs(v["plain"]), "plain is not the expected canonical JSON"
    # The other direction: the same bytes come out of a second implementation.
    c = AESGCM(k).encrypt(ub(m["body"]["nonce"]), jcs(v["plain"]), v["aad"].encode())
    assert b64(c) == m["body"]["ciphertext"]
    sig = signing_key(keys, "sender").sign(jcs({"kind": "guide.message.v1", "messageHash": m["messageHash"]}))
    assert b64(sig) == m["signature"]
    print(f"OK {path.name}: recipients={len(v['recipients'])}")


def check_refused_messages(path, keys):
    sender = signing_key(keys, "sender").public_key()
    cases = json.loads(path.read_text())
    assert cases
    for c in cases:
        try:
            open_message(c["sealed"], sender, keys, c["openWith"]["key"], c["openWith"]["deviceId"])
        except Refused as e:
            assert str(e) == c["expectedError"], f"{c['case']}: {e} instead of {c['expectedError']}"
        else:
            raise AssertionError(f"{c['case']} was accepted")
    print(f"OK {path.name}: refused={len(cases)}")


def check_signatures(path, transfer, keys):
    v = json.loads(path.read_text())
    pub = signing_key(keys, v["signer"]).public_key()
    assert b64(pub.public_bytes_raw()) == v["signPublicKey"]
    r = v["receipt"]
    pub.verify(ub(r["signature"]), jcs(r["body"]))
    env = json.loads(transfer.read_text())["envelope"]
    hdr = env["body"]["header"]
    assert r["body"] == {
        "kind": "guide.receipt.v1",
        "transferId": hdr["transferId"],
        "envelopeHash": env["envelopeHash"],
        "recipientDeviceId": hdr["recipientDeviceId"],
        "savedAt": r["body"]["savedAt"],
        "result": "saved",
    }
    try:
        pub.verify(ub(r["signature"]), jcs({**r["body"], "savedAt": "2027-01-01T00:00:00Z"}))
    except InvalidSignature:
        pass
    else:
        raise AssertionError("changed receipt was accepted")
    e = v["enrollment"]
    signed = {"kind": "guide.enroll.v1", "challenge": e["challenge"], "certFingerprint": e["certFingerprint"]}
    pub.verify(ub(e["signature"]), jcs(signed))
    print(f"OK {path.name}: receipt, enrollment")


def main():
    d = Path(sys.argv[1])
    keys = json.loads((d / "test_keys.json").read_text())
    names = ["empty", "one-byte", "full-chunk", "short-last"]
    for name in names:
        check(d / f"{name}.json", keys)
    messages = ["message-direct", "message-group"]
    for name in messages:
        check_message(d / f"{name}.json", keys)
    check_refused_messages(d / "message-negative.json", keys)
    check_signatures(d / "signatures.json", d / "one-byte.json", keys)
    print(f"ALL {len(names) + len(messages) + 2} VECTORS VERIFIED")


if __name__ == "__main__":
    main()
