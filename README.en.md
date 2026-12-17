# PurrCrypt PHP

PHP port of [PurrCrypt](https://github.com/vxfemboy/purrcrypt). It reads and writes the original cat and dog message formats using OpenSSL.

Version 0.3.0. PHP 8.4, MIT license.

[Русский README](README.md) | [Porting notes](docs/PORTING.en.md) | [Security](SECURITY.md) | [Changelog](CHANGELOG.md)

> The normal Rust message format is preserved and cross-tested. AnimalCipher alone is not encryption.

This revision uses snake_case for project-owned methods and variables, including the PHP public methods. Key and packet formats and the demo chat JSON protocol are unchanged.

## Motivation

Rust is an excellent choice for a standalone utility. But how do you use PurrCrypt in a conventional client/server project when the server runs PHP and the client may be written in Java, Python or C++? The goal was to retain the original cryptographic format and its playful Cat/Dog representation without running a separate Rust process on the server.

This port addresses that need: it runs directly in PHP and interoperates with the [C++ port](https://github.com/DrZimmer1/purrcrypt_cpp). A real PHP/Android exchange was tested on a server and phone. This is not a claim of absolute security: authentication, key storage and network protocol security remain application responsibilities.

## Quick start

Requires PHP 8.4, `openssl`, `hash`, `zlib`, and OpenSSL support for secp256k1/AES-256-GCM. No Composer, SSH, shell, FFI or Rust is required on the server.

1. Copy `PurrCrypt.php` into your application, preferably outside the public document root.
2. Temporarily put `selftest.php` next to it and open it in a browser. Expect nine `PASS` entries and `"ok": true`.
3. Open `demo.php` for a Russian-language interactive playground, a two-way exchange between disposable keys and API examples. Enter fictional data only: processing is server-side.
4. Remove or restrict access to the public demo and self-test after use. The application only needs `PurrCrypt.php`.

```php
<?php
require_once __DIR__ . '/PurrCrypt.php';

$keys = PurrCrypt::generate_key_pair();

$ciphertext = PurrCrypt::encrypt(
    'Hello, world!',
    $keys['public'],
    PurrCrypt::CAT
);

$plaintext = PurrCrypt::decrypt($ciphertext, $keys['private']);
echo $plaintext; // Hello, world!
```

Each encryption generates a fresh ephemeral key pair. Encrypting the same message twice need not produce the same ciphertext. Compare recovered bytes, not the appearance of the animal words.

## Client and server

```text
          CLIENT                             SERVER
   +----------------+                   +----------------+
   | C.pub / C.key  |                   | S.pub / S.key  |
   +----------------+                   +----------------+
           |        trusted key exchange         |
           | ----------- C.pub ----------------> |
           | <---------- S.pub ----------------- |
           |                                     |
   encrypt(msg, S.pub) ---- HTTPS POST ------> decrypt(S.key)
           |                                     |
   decrypt(C.key) <-------- HTTPS response ---- encrypt(reply, C.pub)
           |                                     |
        response                               request

   C.key and S.key never travel. HTTPS is still required.
```

```php
// Educational simulation of two parties in one PHP process.
$client = PurrCrypt::generate_key_pair();
$server = PurrCrypt::generate_key_pair();

$request = PurrCrypt::encrypt('ping', $server['public'], PurrCrypt::CAT);
$received = PurrCrypt::decrypt($request, $server['private']);

$response = PurrCrypt::encrypt('pong: ' . $received, $client['public'], PurrCrypt::DOG);
$reply = PurrCrypt::decrypt($response, $client['private']);
```

A real application stores the two key pairs separately and distributes public keys through a trusted mechanism. Identity binding, authentication and replay protection belong to the application protocol. Do not treat the example as a complete secure network protocol.

## API

All methods are static. PHP strings are byte sequences here; text is not transcoded. Ordinary input and cryptographic failures throw `PurrCryptException`.

| Method | Result |
| --- | --- |
| `check_environment(): void` | Check extensions and algorithms |
| `generate_key_pair(): array` | `['public' => string, 'private' => string]` |
| `public_from_private(string $private_key): string` | Derive the public key |
| `encrypt(string $plaintext, string $public_key, string $dialect = CAT, int $max_plaintext_bytes = 1048576): string` | Cat/Dog ciphertext |
| `decrypt(string $ciphertext, string $private_key, int $max_plaintext_bytes = 1048576, int $max_ciphertext_bytes = 33554432): string` | Recovered bytes; automatic dialect recognition |
| `encode_animal(string $data, string $dialect = CAT): string` | Encoding only |
| `decode_animal(string $content): string` | Decoding only |

`CAT` and `DOG` are `PurrCrypt::CAT` and `PurrCrypt::DOG`. Public parameter names are unchanged, including for PHP named arguments.

### Import Rust keys

```php
// Example: use an application-private storage location.
$private_key = trim(file_get_contents('/safe/path/alice.key'));
$public_key = PurrCrypt::public_from_private($private_key);
```

Keys are standard Base64: a 32-byte private scalar and a 33-byte compressed SEC1 public point. Encryption also accepts an uncompressed 65-byte public point. Original `.pub`/`.key` file contents can be used directly. Never publish the private key; the file format is not secure storage.

### Encoding only

```php
$words = PurrCrypt::encode_animal('Hello!', PurrCrypt::DOG);
$bytes = PurrCrypt::decode_animal($words);
```

This is not encryption. Anyone familiar with the format can recover the data without a key.

### JSON, limits and errors

```php
$payload = json_encode(['message' => 'Hello'], JSON_THROW_ON_ERROR);
$ciphertext = PurrCrypt::encrypt(
    $payload, $server_public_key, PurrCrypt::CAT,
    max_plaintext_bytes: 16_384
);

// On the server, after request checks and client authentication.
try {
    $json = PurrCrypt::decrypt(
        $ciphertext, $server_private_key,
        max_plaintext_bytes: 16_384, max_ciphertext_bytes: 524_288
    );
    $data = json_decode($json, true, 512, JSON_THROW_ON_ERROR);
    // Next: application schema checks, authorization and replay protection.
} catch (PurrCryptException | JsonException $exception) {
    http_response_code(400);
    echo 'Invalid message';
}
```

Send ciphertext in HTTPS POST bodies rather than URLs. Defaults: 1 MB (1,048,576 bytes) of plaintext and 32 MB (33,554,432 bytes) of incoming ciphertext. Consider `memory_limit`, `post_max_size`, proxy and web server limits as well. AnimalCipher significantly expands poorly compressible data; large files are not this port's primary use case. The low-level `encode_animal`/`decode_animal` methods do not impose their own input limits; enforce limits in your application.

## Inside the format

```text
plaintext -> zlib -> AES-256-GCM -> binary packet -> Base64 -> AnimalCipher
                        ^
                        |
             ECDH -> HKDF(key, nonce)

binary packet:
+----------------------+----------------------+----------------+
| ephemeral SEC1 point | encrypted zlib bytes | GCM tag        |
| 33 bytes             | N bytes              | 16 bytes       |
+----------------------+----------------------+----------------+
```

HKDF salt: `purrcrypt-salt`; info strings: `encryption key` and `nonce`. AAD is empty; the 12-byte nonce is derived from ECDH and is not transmitted separately. Cryptographic operations are delegated to OpenSSL. For details on DER, leading zeros, HKDF arguments, the unusual 5/6/5 and 4/4-bit tails and Rust/PHP differences, see [porting notes](docs/PORTING.en.md).

## Tests

The interoperability tests use the original `purr` from commit [`88c7e96`](https://github.com/vxfemboy/purrcrypt/tree/88c7e96eb9e5262952db71aa027ad4393794b2eb). `cross_test.py` compares decrypted bytes in both directions, including empty and binary messages. Previous test results are in `tests/`. The library and browser demo were exercised on PHP 8.4 with OpenSSL 3.5.

Developer commands (not needed on shared hosting):

```sh
php selftest.php
python3 tests/demo_smoke.py
python3 tests/cross_test.py /absolute/path/to/purr
```

To obtain the reference implementation with internet access and Rust installed:

```sh
git clone https://github.com/vxfemboy/purrcrypt.git upstream-purrcrypt
cd upstream-purrcrypt
git checkout 88c7e96eb9e5262952db71aa027ad4393794b2eb
cargo build
cargo test
```

Upstream does not ship a Cargo.lock. For reproducibility, `tests/upstream-Cargo.lock` records the lock file used in this release. Copy it to the upstream directory as `Cargo.lock` and use `cargo build --locked` and `cargo test --locked` (Rust 1.100.1 was used for this dependency set). Dependencies themselves are not bundled here.

## License and attribution

Port: Copyright (c) 2026 DrZimmer. MIT permits commercial and proprietary use without disclosing the incorporating project’s source code, provided copyright and permission notices are retained. For integration, support or custom development: [Telegram](https://t.me/DrZimmer), DrZimmer@yandex.ru. Third-party licenses continue to apply.

MIT; see [LICENSE](LICENSE). Original PurrCrypt notice retained, Copyright (c) 2025 sad. This is an independent port, not an official upstream release; author credits are in [AUTHORS.md](AUTHORS.md). Tests and their results are in `tests/`.

## Network example

For Android interoperability, see the [chat example](docs/CHAT.en.md). This is a test lab, not part of the library API. The separate C++/JNI/Python port is published as [purrcrypt_cpp](https://github.com/DrZimmer1/purrcrypt_cpp).

## Runnable examples and outputs

`php examples/exchange.php` — expected output in [examples/output.txt](examples/output.txt). Browser examples: `demo.php` (forms and responses), `chat.php` (handshake, plaintext and packets). `tests/rust-vectors.json` contains reference packets and a deliberately public test private key (scalar 1); never use it in an application. [tests/selftest-results.json](tests/selftest-results.json) records a local run. `tests/chat_smoke.py` tests HTTP exchange using the C++ CPython extension: `python3 tests/chat_smoke.py /path/to/cpp/build`.

## Project layout

`docs/` covers porting and chat setup; `examples/` contains runnable examples and expected output; `tests/` contains checks and vectors; `tools/` generates local credentials; `.github/` contains CI.

```text
purrcrypt_php/
├── .github/
│   └── workflows/
│       └── php.yml
├── docs/
│   ├── CHAT.en.md
│   ├── CHAT.ru.md
│   ├── PORTING.en.md
│   └── PORTING.ru.md
├── examples/
│   ├── exchange.php
│   └── output.txt
├── tests/
│   ├── bridge.php
│   ├── chat_smoke.py
│   ├── cross-results.json
│   ├── cross_test.py
│   ├── demo-results.json
│   ├── demo_smoke.py
│   ├── rust-vectors.json
│   ├── selftest-results.json
│   └── upstream-Cargo.lock
├── tools/
│   └── chat_key.py
├── .gitignore
├── AUTHORS.md
├── CHANGELOG.md
├── chat.config.example.php
├── chat.php
├── demo.php
├── LICENSE
├── PurrCrypt.php
├── README.en.md
├── README.md
├── SECURITY.md
└── selftest.php
```

**.github/workflows/**

- `php.yml` — CI: PHP syntax and self-test.

**Root**

- `.gitignore` — Git exclusions for local files and build output.
- `AUTHORS.md` — Author credits for upstream and port.
- `CHANGELOG.md` — Change history.
- `LICENSE` — MIT and copyright notices.
- `PurrCrypt.php` — Standalone PHP library.
- `README.en.md` — English documentation.
- `README.md` — Main Russian documentation.
- `SECURITY.md` — Security limitations and vulnerability reporting.
- `chat.config.example.php` — Configuration template without a live endpoint or secret.
- `chat.php` — Web UI, pairing and diagnostic chat API.
- `demo.php` — Browser forms and API examples.
- `selftest.php` — Standalone PHP/OpenSSL check over HTTP or CLI.

**docs/**

- `CHAT.en.md` — Chat setup in English.
- `CHAT.ru.md` — Chat setup in Russian.
- `PORTING.en.md` — Porting notes in English.
- `PORTING.ru.md` — Porting notes in Russian.

**examples/**

- `exchange.php` — Minimal encryption/decryption example.
- `output.txt` — Expected example plaintext.

**tests/**

- `bridge.php` — CLI adapter for cross-tests; not a web API.
- `chat_smoke.py` — Local handshake and message tests using C++ CPython.
- `cross-results.json` — Recorded local cross-test result.
- `cross_test.py` — Cross-implementation checks against Rust.
- `demo-results.json` — Recorded demo HTTP checks.
- `demo_smoke.py` — Automated demo HTTP checks.
- `rust-vectors.json` — Rust reference packets, public test key and plaintext bytes.
- `selftest-results.json` — Recorded nine local PHP checks.
- `upstream-Cargo.lock` — Pinned upstream dependencies for reproducible tests.

**tools/**

- `chat_key.py` — Local chat operator key generation.
