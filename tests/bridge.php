<?php

declare(strict_types=1);

// Адаптер для cross_test.py. Через HTTP запускать нельзя.
if (PHP_SAPI !== 'cli') {
    http_response_code(404);
    exit;
}

require dirname(__DIR__) . '/PurrCrypt.php';

try {
    switch ($argv[1] ?? '') {
        case 'gen':
            echo json_encode(PurrCrypt::generate_key_pair(), JSON_THROW_ON_ERROR);
            break;

        case 'public':
            echo PurrCrypt::public_from_private(file_get_contents($argv[2]));
            break;

        case 'encrypt':
            $public_key = file_get_contents($argv[2]);
            $plaintext = file_get_contents($argv[3]);
            echo PurrCrypt::encrypt($plaintext, $public_key, $argv[4]);
            break;

        case 'decrypt':
            $private_key = file_get_contents($argv[2]);
            $ciphertext = file_get_contents($argv[3]);
            echo PurrCrypt::decrypt($ciphertext, $private_key);
            break;

        case 'encode':
            echo PurrCrypt::encode_animal(file_get_contents($argv[2]), $argv[3]);
            break;

        case 'decode':
            echo PurrCrypt::decode_animal(file_get_contents($argv[2]));
            break;

        default:
            throw new RuntimeException('Unknown command');
    }
} catch (Throwable $exception) {
    fwrite(STDERR, $exception->getMessage() . "\n");
    exit(1);
}
