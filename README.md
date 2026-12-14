# pqc — an encrypted image, signed with Falcon-512

![encrypted pqc](pqc.encrypted.png)

The picture above is not just a noisy sketch. Hidden in its pixels is a
complete, encrypted copy of another image. The fuzzy sketch is a deliberate hint;
everything else only comes back with the key — which is included here, so you can
try it yourself.

It is signed with Falcon-512, the post-quantum signature scheme Solana favours for
its transactions.

## Decrypt it

You need Python 3.9 or newer.

1. Download this repository (green **Code** button → **Download ZIP**, then unzip),
   or clone it with git.
2. Open a terminal in that folder and install the four libraries the script uses:

   ```
   pip install cryptography pillow numpy "pqcrypto<1"
   ```

   `pqcrypto` must be below version 1.0, because 1.0 removed Falcon.

3. Run:

   ```
   python pqc_crypt.py decrypt pqc.encrypted.png pqc.share-keys.json out.png
   ```

You should see `Falcon-512 signature valid`, and the hidden image appears as `out.png`.

## Files

| File | What it is |
| --- | --- |
| `pqc.encrypted.png` | The encrypted image. Must stay a lossless PNG — see below. |
| `pqc.encrypted.png.sig` | Falcon-512 signature over `pqc.encrypted.png` (655 bytes). |
| `pqc.share-keys.json` | The AES-256 key and the Falcon-512 public key. |
| `pqc.manifest.json` | Hashes of the files, for checking your download. |
| `pqc_crypt.py` | The script that encrypts, signs, verifies and decrypts. |

**Do not re-save, resize, screenshot or convert `pqc.encrypted.png`.** The data lives
in the exact pixel values. Any change breaks the signature and the decryption — which
is also a quick way to see the signature doing its job.

## How it works

- **Encryption: AES-256-GCM.** The whole original file is encrypted. The ciphertext is
  stored in the low 7 bits of every colour value, which is what makes the static.
- **Outline:** the top bit of every colour value is random static that is only
  slightly denser along the edges of the hidden picture, so a faint ghost of it shows.
  This part is not encrypted and is visible to everyone on purpose. The original is
  small, so it is enlarged to 788×800 for the sketch to be visible.
- **Signature: Falcon-512.** A post-quantum signature over the encrypted PNG proves it
  has not been altered since it was signed. Falcon is a signature scheme; it does not
  encrypt anything, which is why AES does that part.

## Why Falcon-512

Solana's post-quantum proposals (SIMD-0759, SIMD-0742 and SIMD-0714) are about
signatures, and Falcon-512 is the front-runner because its signatures are small.

| Scheme | Public key | Signature |
| --- | --- | --- |
| Ed25519 (Solana today, not quantum-safe) | 32 bytes | 64 bytes |
| Falcon-512 (this image) | 897 bytes | 655 bytes here; varies slightly per signature |
| SLH-DSA-SHAKE-256f (hash-based alternative) | 64 bytes | 49,856 bytes |

## Encrypt your own image

```
python pqc_crypt.py encrypt yourimage.png --outline
```

Leave off `--outline` for pure noise with no hint. This writes
`yourimage.encrypted.png`, its `.sig`, `yourimage.share-keys.json`,
`yourimage.manifest.json` and `yourimage.keys.json`.

Keep `yourimage.keys.json` private: it contains the secret signing key.

## Caveats

- This is a demonstration. The key is published right next to the ciphertext, so
  nothing here is actually secret.
- Falcon comes from the PQClean C implementation, through the `pqcrypto` package. It
  is the round-3 Falcon submission, so its signatures may not be compatible with
  NIST's standardised version (FN-DSA, FIPS 206) or with what Solana finally ships.
