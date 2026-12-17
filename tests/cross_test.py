#!/usr/bin/env python3
"""Сравнение с оригинальной утилитой purr.
Запуск: python3 tests/cross_test.py /absolute/path/to/purr
"""
import base64
import json
import os
from pathlib import Path
import random
import subprocess
import sys
import tempfile

RUST = Path(sys.argv[1]).resolve()
BRIDGE = Path(__file__).with_name('bridge.php')
counts = {}


def check(name, condition):
    if not condition:
        raise AssertionError(name)
    counts[name] = counts.get(name, 0) + 1


def run(command, ok=True):
    process = subprocess.run(
        [str(arg) for arg in command], input=b'cat\n',
        capture_output=True, env=env, timeout=30,
    )
    if ok and process.returncode:
        raise RuntimeError(f'{command}: {process.stderr.decode(errors="replace")}')
    if not ok and process.returncode == 0:
        raise AssertionError(f'Unexpected success: {command}')
    return process.stdout


def php(*args, ok=True):
    return run(['php', BRIDGE, *args], ok)


def rust(*args, ok=True):
    return run([RUST, *args], ok)


with tempfile.TemporaryDirectory(prefix='purrcross-') as temporary:
    root = Path(temporary)
    env = dict(os.environ, HOME=str(root), XDG_CONFIG_HOME=str(root))
    rust('genkey', 'rust')
    rust('genkey', 'wrong')
    public_dir = root / '.purr/keys/public'
    private_dir = root / '.purr/keys/private'
    pair = json.loads(php('gen'))
    (public_dir / 'php.pub').write_text(pair['public'])
    (private_dir / 'php.key').write_text(pair['private'])
    (private_dir / 'php.key').chmod(0o600)

    # Скаляр 1 проверяет сохранение ведущих нулей. Публичная точка известна заранее.
    (private_dir / 'one.key').write_bytes(base64.b64encode(bytes(31) + b'\x01'))
    (private_dir / 'one.key').chmod(0o600)
    (public_dir / 'one.pub').write_bytes(base64.b64encode(bytes.fromhex(
        '0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798'
    )))
    for key in ('rust', 'php', 'one'):
        check('public_from_private', php('public', private_dir / (key + '.key'))
              == (public_dir / (key + '.pub')).read_bytes())

    rng = random.Random(524)
    payloads = [
        b'', b'x', b'xy', b'xyz', b'Hello', 'Привет, мир! 🐱🐶 日本語'.encode(),
        bytes(range(256)), b'\0' * 8192, rng.randbytes(4096),
        rng.randbytes(65536), b'abc' * 32768,
    ]
    source, cipher, output = (root / name for name in ('plain', 'cipher', 'out'))

    # Для каждой пары ключей проверяем все четыре направления обмена.
    for key in ('rust', 'php', 'one'):
        public_key = public_dir / (key + '.pub')
        private_key = private_dir / (key + '.key')
        for dialect in ('cat', 'dog'):
            for payload in payloads:
                source.write_bytes(payload)
                rust('-e', '-r', key, '-i', source, '-o', cipher, '--dialect', dialect)
                check('Rust -> PHP', php('decrypt', private_key, cipher) == payload)
                rust('-d', '-k', key, '-i', cipher, '-o', output)
                check('Rust -> Rust', output.read_bytes() == payload)
                cipher.write_bytes(php('encrypt', public_key, source, dialect))
                check('PHP -> PHP', php('decrypt', private_key, cipher) == payload)
                rust('-d', '-k', key, '-i', cipher, '-o', output)
                check('PHP -> Rust', output.read_bytes() == payload)

    source.write_bytes(b'authenticated test')
    public_key = public_dir / 'rust.pub'
    private_key = private_dir / 'rust.key'
    for dialect in ('cat', 'dog'):
        first_packet = php('encrypt', public_key, source, dialect)
        second_packet = php('encrypt', public_key, source, dialect)
        check('fresh ephemeral key', first_packet != second_packet)
        cipher.write_bytes(first_packet)
        php('decrypt', private_dir / 'wrong.key', cipher, ok=False)
        check('wrong private key', True)

        # Меняем байт шифротекста и байт тега, сохраняя правильный AnimalCipher.
        packet = bytearray(base64.b64decode(php('decode', cipher)))
        for offset in (33, len(packet) - 1):
            altered_packet = packet.copy()
            altered_packet[offset] ^= 1
            raw_file = root / 'raw'
            raw_file.write_bytes(base64.b64encode(altered_packet))
            cipher.write_bytes(php('encode', raw_file, dialect))
            php('decrypt', private_key, cipher, ok=False)
            check('tampered ciphertext/tag', True)
            rust('-d', '-k', 'rust', '-i', cipher, '-o', output, ok=False)
            check('Rust rejects tampering', True)
        cipher.write_bytes(first_packet + b'invalid ')
        php('decrypt', private_key, cipher, ok=False)
        check('invalid animal words', True)

    for scalar in (bytes(32), bytes.fromhex(
        'fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141'
    ), bytes(33)):
        invalid_key = root / 'bad.key'
        invalid_key.write_bytes(base64.b64encode(scalar))
        php('public', invalid_key, ok=False)
        check('invalid scalar', True)
    for point in (b'\x02' + b'\xff' * 32, b'\x04' + b'\0' * 64, b'bad'):
        invalid_key = root / 'bad.pub'
        invalid_key.write_bytes(base64.b64encode(point))
        php('encrypt', invalid_key, source, 'cat', ok=False)
        check('invalid public key', True)
    for dialect in ('cat', 'dog'):
        for size in (0, 1, 2, 3, 4, 5, 256, 257, 258, 4096):
            data = rng.randbytes(size)
            source.write_bytes(data)
            cipher.write_bytes(php('encode', source, dialect))
            check('raw animal roundtrip', php('decode', cipher) == data)

print(json.dumps({'checks': counts, 'total': sum(counts.values())}, indent=2))
