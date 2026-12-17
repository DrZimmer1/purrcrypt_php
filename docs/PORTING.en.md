# Porting notes: from Rust to PHP

[README](../README.en.md) | [Русский](PORTING.ru.md)

The goal is not to invent a new protocol but to preserve the original PurrCrypt format. The interesting parts are at library boundaries: where Rust works with byte arrays and typed key objects, PHP expects PEM, strings and separate OpenSSL parameters.

For another port, the first things to check are the key formats, HKDF and the last AnimalCipher block.

## 1. Source map

Pinned [upstream commit](https://github.com/vxfemboy/purrcrypt/tree/88c7e96eb9e5262952db71aa027ad4393794b2eb): `88c7e96eb9e5262952db71aa027ad4393794b2eb`.

| Rust | PHP | Responsibility |
| --- | --- | --- |
| [`keys.rs`](https://github.com/vxfemboy/purrcrypt/blob/88c7e96eb9e5262952db71aa027ad4393794b2eb/src/keys.rs) | `generate_key_pair`, `import_public_point`, `import_private_key`, `derive_key_material` | SEC1, ECDH, HKDF, AES-GCM |
| [`crypto.rs`](https://github.com/vxfemboy/purrcrypt/blob/88c7e96eb9e5262952db71aa027ad4393794b2eb/src/crypto.rs) | `encrypt`, `decrypt` | Compression, cryptography and encoding order |
| [`cipher/mod.rs`](https://github.com/vxfemboy/purrcrypt/blob/88c7e96eb9e5262952db71aa027ad4393794b2eb/src/cipher/mod.rs) | `encode_animal`, `decode_animal` | Bit packing and tails |
| [`cipher/patterns.rs`](https://github.com/vxfemboy/purrcrypt/blob/88c7e96eb9e5262952db71aa027ad4393794b2eb/src/cipher/patterns.rs) | `get_tables` | Word variations and reverse mapping |

The original CLI, configuration, file-based key store and interactive prompts are deliberately omitted. On shared hosting, operations must work within a PHP request; the application chooses where to store data.

## 2. Keys: Base64 is not PEM

Rust stores a private scalar `d` as 32 bytes and a public point `Q` as compressed SEC1. Both are then Base64 encoded. PHP OpenSSL cannot import those strings as complete keys.

```text
Rust .key: Base64(d[32])       Rust .pub: Base64(02/03 || X[32])
              |                              |
          decode                         decode
              |                              |
       ECPrivateKey DER                SPKI DER
              |                              |
             PEM                            PEM
              |                              |
   openssl_pkey_get_private()    openssl_pkey_get_public()
```

**Compressed public point.** Prefix `02` means even Y, `03` means odd Y; the remaining 32 bytes are big-endian X. Export is straightforward using `openssl_pkey_get_details()`, but import needs a container. We build SubjectPublicKeyInfo (SPKI), not our own point recovery algorithm:

```text
SEQUENCE (30)
+-- SEQUENCE (30)                 AlgorithmIdentifier
|   +-- OID 1.2.840.10045.2.1    id-ecPublicKey
|   `-- OID 1.3.132.0.10         secp256k1
`-- BIT STRING (03)
    +-- 00                       unused bits = 0
    `-- 02/03 || X[32]           SEC1 point
```

In `import_public_point()`, `301006072a8648ce3d020106052b8104000a` is a DER AlgorithmIdentifier with two OIDs, not an arbitrary magic salt. We wrap the input after checking length and prefix; OpenSSL parses the point. A 65-byte uncompressed public point starting with `04` is also accepted by the API, but the ephemeral packet point is always 33 bytes.

**Private key.** ECPrivateKey is defined in RFC 5915. The public point is optional; OpenSSL computes Q = dG. For this curve the container is:

```text
SEQUENCE (30)
+-- INTEGER (02)       01
+-- OCTET STRING (04)  d[32]
`-- [0] (a0)
    `-- OID 1.3.132.0.10
```

The PHP `der()` helper only implements short-form lengths (up to 127), sufficient for these specific structures; `pem()` provides the textual wrapper. This is not a general ASN.1 library. A zero scalar or value >= the group order is rejected before import.

**Leading zeros.** `openssl_pkey_get_details()` may return coordinates or `d` without leading zero bytes. Without `pad_ec_component()`, key lengths can be wrong. A reference case is `d = 1`: 31 zero bytes followed by `01`. Its public key is the secp256k1 generator. Tests cover it; this is a publicly known insecure private key, never use it outside testing.

## 3. ECDH and HKDF: the secret is not the final key

Rust's `EphemeralSecret::diffie_hellman()` and `diffie_hellman()` produce a shared secret. HKDF-SHA256 performs Extract, then two Expands. PHP's `openssl_pkey_derive($public_key, $private_key, 32)` must return the same 32-byte secret.

```text
  Encrypting side                           Recipient
  e = fresh secret                          d = static secret
  E = eG                                   Q = dG
         e * Q ---- shared secret ---- d * E
                         |
               HKDF-Extract(SHA256,
                 salt="purrcrypt-salt")
                         |
                        PRK
                   /           \
           Expand 32           Expand 12
       "encryption key"         "nonce"
              |                    |
         AES key (32)          nonce (12)
```

`hash_hkdf('sha256', $shared_secret, $length, $info, $salt)` performs both stages. Two calls with the same IKM and salt but different `info` in `derive_key_material()` are mathematically equivalent to two Expands from one PRK. PHP expects `info` before `salt`.

Do not substitute a simple SHA-256 hash, add a random IV to the format, or change the `info` strings. The nonce is derived, not transmitted. A fresh ephemeral key is mandatory for every encryption: reusing the same AES-GCM key/nonce pair is dangerous. Never cache ephemeral keys.

## 4. AES-GCM: the tag is easy to lose

Rust `Aead::encrypt()` returns ciphertext with the tag appended. PHP `openssl_encrypt()` returns ciphertext and writes the tag into a separate by-reference parameter. Without `OPENSSL_RAW_DATA`, PHP adds another Base64 layer, breaking the format.

```text
  offset   0                   33                   L-16           L
           +-------------------+--------------------+--------------+
  packet   | E: compressed SEC1| ciphertext         | GCM tag      |
           +-------------------+--------------------+--------------+
           | 33 bytes          | N bytes            | 16 bytes     |

  nonce:   derived (12 bytes), not present in packet
  AAD:     empty
  outer:   AnimalCipher(Base64(packet))
```

`decrypt()` splits exactly 16 tag bytes rather than accepting an arbitrary length. This matters because PHP OpenSSL allows callers to supply different tag lengths. A `false` GCM result prevents decompression. The strict `=== false` check matters: empty strings are valid data. Zlib decompression runs only after successful authentication, with an output limit.

## 5. Zlib is neither gzip nor raw DEFLATE

Upstream uses `flate2::ZlibEncoder`/`ZlibDecoder`; PHP uses `gzcompress`/`gzuncompress`. The internal DEFLATE output for a given input can differ, but the zlib format and recovered bytes are compatible. Do not compare randomized ciphertexts character by character: besides compression differences, ephemeral keys make each packet fresh.

Sizes and offsets are byte-based (`strlen`, `ord`, `chr`, `substr`), not Unicode character counts. Cyrillic, emoji, NUL and arbitrary binary files are all valid.

## 6. AnimalCipher: the unusual part

It is tempting to use a Base64 algorithm with words instead of its alphabet. That breaks the tail format. The inner Base64 is already generated; AnimalCipher repacks its ASCII bytes (or arbitrary bytes when called directly).

```text
  3 bytes / 24 bits
  +--------+--------+--------+
  | byte A | byte B | byte C |
  +--------+--------+--------+
  |  6  |  6  |  6  |  6  |  -> positions 0,1,2,3

  2 bytes / 16 bits           1 byte / 8 bits
  |  5  |   6   |  5  |       |  4  |  4  |
      3 words                     2 words
```

| Position | Cat letters | Dog letters | Repetition bit widths |
| --- | --- | --- | --- |
| 0 | `mew` | `wof` | 2+2+2 |
| 1 | `pur` | `bark` | 2+2+2 / 2+2+1+1 |
| 2 | `nya` | `arf` | 2+2+2 |
| 3 | `meow` | `yip` | 2+2+1+1 / 2+2+2 |

Bits encode repetition counts minus one. For three letters, 63 (111111) produces `mmmmeeeewwww`; for four letters it produces `mmmmeeeeooww`. Zero means one occurrence of every letter. The fifth templates `mrp` and `wrf` exist upstream, but normal `process_data()` uses only positions 0–3.

Two-byte tail: shifts 11, 5, 0 and masks 31, 63, 31. One-byte tail: shift 4 and mask 15. Reassembling the last block is an easy place to make a mistake; ordinary 6/6/4 is not correct here.

Instead of upstream's regular expressions, the port constructs a table of 64 canonical words for each template and a reverse `word -> value` mapping. The decoder scans the input by spaces, keeps at most four values for the current block and validates each position. It avoids `explode()` over the whole message to avoid a large array of PHP strings.

The trailing space is retained. Input words may come from either dialect, but only at expected positions. The port is stricter than upstream: trailing ASCII whitespace is accepted, but arbitrary internal double spaces, reordered words and noncanonical variations are not. This is a deliberate decoder difference, not a new format for normal packets.

## 7. Security boundary

- The original cryptographic construction is retained; its formal security proof and the whole of OpenSSL are outside this port's scope.
- Plaintext, private keys, shared secrets and HKDF material are not logged. `@` on expected-to-fail OpenSSL calls suppresses diagnostic warnings; each result is checked explicitly. Failure is not treated as success.
- Anyone with a recipient's public key can produce a ciphertext. AES-GCM verifies integrity under the derived key, not sender identity.
- Replay protection, binding keys to identities and key management are outside this library. Compromise of the recipient's static private key enables decryption of saved past messages. Compression before encryption can also leak length information, especially when an attacker can influence data adjacent to secrets.
- PHP does not guarantee zeroization of all string copies in memory. Limits and error checks are not a substitute for securing the surrounding application.

## 8. Test methodology and remaining work

The original `purr` was built without source modifications from the pinned commit, using the recorded Cargo.lock. We did not reimplement the Rust reference in PHP to test PHP against itself.



Three key origins (Rust, PHP and scalar=1), two dialects and 11 input cases give 66 tests per direction. `tests/cross_test.py` compares exact recovered bytes and original CLI exit status with temporary key storage. `tests/rust-vectors.json` and `selftest.php` contain real Rust packets to test hosting without a compiler. The original run is recorded in `tests/cross-results.json`.

Further work includes load testing in the target environment and exhaustive handling of upstream's noncanonical inputs. The C++ port uses the same approach.
