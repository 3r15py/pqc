"""Encrypt a file into a PNG of ciphertext and sign it with Falcon-512.

  python pqc_crypt.py encrypt pqc.png     -> pqc.encrypted.png, .sig, pqc.keys.json, pqc.manifest.json
  python pqc_crypt.py encrypt pqc.png --outline   (same, but a fuzzy sketch of the picture stays visible)
  python pqc_crypt.py decrypt pqc.encrypted.png pqc.share-keys.json out.png

Confidentiality: AES-256-GCM (Falcon is a signature scheme and cannot encrypt).
Authenticity:    Falcon-512, from the PQClean C implementation via the pqcrypto package.
"""
import hashlib, json, math, os, sys
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
import numpy as np
from PIL import Image, ImageFilter
from pqcrypto.sign import falcon_512          # needs pqcrypto below 1.0; 1.0 dropped Falcon

PARAM_NAME = "Falcon-512"


# ---------------------------------------------------------------- container
MAGIC = b"INUENC01"


HINT = 0.30              # how strongly the sketch shows through the static (0 = not at all, 1 = full)
MIN_SIDE = 700           # outline mode enlarges pictures smaller than this
DATA_BITS = 7            # low bits of each channel that carry ciphertext in outline mode


def outline_levels(path, min_bytes):
    """Grainy edge sketch of the picture, as a small level per pixel (this part is NOT secret)."""
    im = Image.open(path).convert("L")
    # low bits must hold the blob, and a small picture needs enlarging for the sketch to show
    while im.width * im.height * 3 * DATA_BITS // 8 < min_bytes or max(im.size) < MIN_SIDE:
        im = im.resize((im.width * 2, im.height * 2), Image.LANCZOS)
    r = max(im.width, im.height) / 1254                         # scale filter sizes with the image
    e = np.asarray(im.filter(ImageFilter.GaussianBlur(1.5 * r)).filter(ImageFilter.FIND_EDGES), dtype=float)
    e[:3], e[-3:], e[:, :3], e[:, -3:] = 0, 0, 0, 0             # filter artefacts at the border
    e = np.clip(e / max(np.percentile(e, 99.5), 1), 0, 1) ** 0.6
    e = np.asarray(Image.fromarray((e * 255).astype(np.uint8)).filter(ImageFilter.GaussianBlur(4 * r)), dtype=float)
    e = np.clip(e / max(np.percentile(e, 99.8), 1), 0, 1)
    top = (1 << (8 - DATA_BITS)) - 1                            # random dither makes it fuzzy
    p = (0.5 - HINT / 2 + HINT * e)[:, :, None]                 # static everywhere, slightly denser on edges
    return np.minimum(np.floor(p * top + np.random.default_rng().random(e.shape + (3,))), top).astype(np.uint8)


def encrypt(path, outline=False):
    stem = os.path.splitext(path)[0]
    plain = open(path, "rb").read()
    key, nonce = AESGCM.generate_key(256), os.urandom(12)
    ct = AESGCM(key).encrypt(nonce, plain, MAGIC)
    blob = MAGIC + nonce + len(ct).to_bytes(8, "big") + ct
    enc_path = stem + ".encrypted.png"
    if outline:
        # high bits of every channel = outline level, low DATA_BITS bits = ciphertext
        hi = outline_levels(path, len(blob))
        h, w = hi.shape[:2]
        blob += os.urandom((w * h * 3 * DATA_BITS + 7) // 8 - len(blob))
        bits = np.unpackbits(np.frombuffer(blob, dtype=np.uint8))[:w * h * 3 * DATA_BITS].reshape(-1, DATA_BITS)
        vals = np.packbits(np.pad(bits, ((0, 0), (8 - DATA_BITS, 0))), axis=1).reshape(h, w, 3)
        Image.fromarray((hi << DATA_BITS) | vals).save(enc_path)
        size = [w, h]
    else:
        side = math.isqrt((len(blob) + 2) // 3) + 1
        blob += os.urandom(side * side * 3 - len(blob))         # random fill to a square
        Image.frombytes("RGB", (side, side), blob).save(enc_path)
        size = [side, side]

    enc = open(enc_path, "rb").read()
    pk, sk = falcon_512.generate_keypair()
    sig = falcon_512.sign(sk, enc)
    assert falcon_512.verify(pk, enc, sig)
    open(enc_path + ".sig", "wb").write(sig)
    json.dump({"WARNING": "SECRET - anyone with aes256_key can decrypt the image",
               "aes256_key": key.hex(), "falcon512_secret_key": sk.hex(), "falcon512_public_key": pk.hex()},
              open(stem + ".keys.json", "w"), indent=2)
    json.dump({"aes256_key": key.hex(), "falcon512_public_key": pk.hex()},
              open(stem + ".share-keys.json", "w"), indent=2)
    manifest = {
        "cipher": "AES-256-GCM", "signature_scheme": PARAM_NAME,
        "original_file": os.path.basename(path), "original_sha3_256": hashlib.sha3_256(plain).hexdigest(),
        "encrypted_file": os.path.basename(enc_path), "encrypted_sha3_256": hashlib.sha3_256(enc).hexdigest(),
        "encrypted_sha256": hashlib.sha256(enc).hexdigest(),
        "encrypted_image_size": size, "outline_visible": outline,
        "signature_file": os.path.basename(enc_path) + ".sig", "signature_bytes": len(sig),
        "signature_sha3_256": hashlib.sha3_256(sig).hexdigest(),
        "falcon512_public_key": pk.hex(),
    }
    json.dump(manifest, open(stem + ".manifest.json", "w"), indent=2)
    print(json.dumps(manifest, indent=2))


def decrypt(enc_path, keys_path, out_path):
    keys = json.load(open(keys_path))
    enc = open(enc_path, "rb").read()
    sig = open(enc_path + ".sig", "rb").read()
    if not falcon_512.verify(bytes.fromhex(keys["falcon512_public_key"]), enc, sig):
        sys.exit("Falcon-512 signature INVALID - refusing to decrypt")
    print("Falcon-512 signature valid")
    blob = Image.open(enc_path).convert("RGB").tobytes()
    raw = np.frombuffer(blob, dtype=np.uint8)
    for k in (4, 6, 7):                                            # outline mode: data is in the low k bits
        if blob[:8] == MAGIC:
            break
        bits = np.unpackbits(raw[:, None], axis=1)[:, 8 - k:].ravel()
        blob = np.packbits(bits[:len(bits) // 8 * 8]).tobytes()
    if blob[:8] != MAGIC:
        sys.exit("not an encrypted container")
    n = int.from_bytes(blob[20:28], "big")
    plain = AESGCM(bytes.fromhex(keys["aes256_key"])).decrypt(blob[8:20], blob[28:28 + n], MAGIC)
    open(out_path, "wb").write(plain)
    print("decrypted ->", out_path, "sha3-256", hashlib.sha3_256(plain).hexdigest())


if __name__ == "__main__":
    if len(sys.argv) in (3, 4) and sys.argv[1] == "encrypt" and sys.argv[3:] in ([], ["--outline"]):
        encrypt(sys.argv[2], outline=len(sys.argv) == 4)
    elif len(sys.argv) == 5 and sys.argv[1] == "decrypt":
        decrypt(*sys.argv[2:])
    else:
        sys.exit(__doc__)
