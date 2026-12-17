<?php

declare(strict_types=1);

/**
 * PurrCrypt PHP — независимый порт PurrCrypt (MIT, Copyright (c) 2025 sad).
 * Оригинал: https://github.com/vxfemboy/purrcrypt
 * Коммит: 88c7e96eb9e5262952db71aa027ad4393794b2eb
 *
 * Формат пакетов сохранён. Криптографические операции выполняет OpenSSL;
 * собственная реализация ограничена форматом ключей и AnimalCipher.
 */
final class PurrCryptException extends RuntimeException
{
}

final class PurrCrypt
{
    public const CAT = 'cat';
    public const DOG = 'dog';

    public const DEFAULT_MAX_PLAINTEXT = 1_048_576;  // 1 МБ (1 048 576 байт)
    public const DEFAULT_MAX_CIPHERTEXT = 33_554_432; // 32 МБ (33 554 432 байта)

    private const CURVE = 'secp256k1';
    private const AES = 'aes-256-gcm';
    private const SALT = 'purrcrypt-salt';
    private const SCALAR_BYTES = 32;
    private const PUBLIC_KEY_BYTES = 33;
    private const NONCE_BYTES = 12;
    private const TAG_BYTES = 16;

    // Порядок группы secp256k1: приватный скаляр должен лежать в диапазоне [1, n-1].
    private const ORDER_HEX = 'fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141';

    // Порядок шаблонов важен: каждое слово занимает свою позицию в группе.
    // Пятые шаблоны сохранены из Rust, но обычный пакет использует позиции 0–3.
    private const PATTERNS = [
        self::CAT => ['mew', 'pur', 'nya', 'meow', 'mrp'],
        self::DOG => ['wof', 'bark', 'arf', 'yip', 'wrf'],
    ];

    private static ?array $tables = null;

    /*--------------------------------------------------*/
    /**
     * Проверяет, сможет ли PHP на этом хостинге выполнять нужные операции.
     * Отсутствие кривой или расширения — ошибка окружения, а не ошибка ключа.
     */
    public static function check_environment(): void
    {
        foreach (['openssl', 'hash', 'zlib'] as $extension) {
            if (!extension_loaded($extension)) {
                throw new PurrCryptException('Missing PHP extension: ' . $extension);
            }
        }

        if (
            !in_array(self::CURVE, openssl_get_curve_names() ?: [], true)
            || !in_array(self::AES, openssl_get_cipher_methods(), true)
            || !function_exists('openssl_pkey_derive')
            || !function_exists('hash_hkdf')
        ) {
            throw new PurrCryptException('Required crypto algorithms unavailable');
        }
    }

    /*--------------------------------------------------*/
    /**
     * Создаёт пару ключей в формате оригинальных файлов .pub и .key.
     *
     * @return array{public: string, private: string} Оба значения в Base64.
     */
    public static function generate_key_pair(): array
    {
        self::check_environment();

        $key = self::generate_ec_key();
        $ec = self::get_ec_details($key);

        if (!isset($ec['d'])) {
            throw new PurrCryptException('Private scalar export unavailable');
        }

        // OpenSSL может отбросить ведущие нули, Rust сохраняет все 32 байта.
        $scalar = self::pad_ec_component($ec['d']);
        self::validate_scalar($scalar);

        return [
            'public' => base64_encode(self::compress_public_point($ec)),
            'private' => base64_encode($scalar),
        ];
    }

    /*--------------------------------------------------*/
    /**
     * Восстанавливает сжатый публичный ключ из приватного скаляра.
     * Удобно для импорта .key без отдельного файла .pub.
     */
    public static function public_from_private(string $private_key): string
    {
        self::check_environment();

        $key = self::import_private_key($private_key);
        $ec = self::get_ec_details($key);

        return base64_encode(self::compress_public_point($ec));
    }

    /*--------------------------------------------------*/
    /**
     * Шифрует строку или бинарные данные публичным ключом получателя.
     * Для каждого сообщения создаётся новая временная пара ключей.
     */
    public static function encrypt(
        string $plaintext,
        string $public_key,
        string $dialect = self::CAT,
        int $max_plaintext_bytes = self::DEFAULT_MAX_PLAINTEXT
    ): string {
        self::check_environment();
        self::check_dialect($dialect);

        if ($max_plaintext_bytes < 1 || strlen($plaintext) > $max_plaintext_bytes) {
            throw new PurrCryptException('Plaintext exceeds configured limit');
        }

        $recipient_key = self::import_public_point(self::decode_base64(trim($public_key)));
        $ephemeral_key = self::generate_ec_key();
        [$encryption_key, $nonce] = self::derive_key_material($recipient_key, $ephemeral_key);

        // Нужен именно поток zlib, а не gzip или raw DEFLATE.
        $compressed = gzcompress($plaintext, 6, ZLIB_ENCODING_DEFLATE);
        if ($compressed === false) {
            throw new PurrCryptException('Compression failed');
        }

        // PHP возвращает тег отдельно, тогда как Rust добавляет его к шифротексту.
        // Подавляем ожидаемый warning OpenSSL; результат обязательно проверяем ниже.
        $tag = '';
        $encrypted = @openssl_encrypt(
            $compressed,
            self::AES,
            $encryption_key,
            OPENSSL_RAW_DATA,
            $nonce,
            $tag,
            '',
            self::TAG_BYTES
        );

        if ($encrypted === false || strlen($tag) !== self::TAG_BYTES) {
            throw new PurrCryptException('Encryption failed');
        }

        $ephemeral_public = self::compress_public_point(self::get_ec_details($ephemeral_key));
        $packet = $ephemeral_public . $encrypted . $tag;

        return self::encode_animal(base64_encode($packet), $dialect);
    }

    /*--------------------------------------------------*/
    /**
     * Расшифровывает пакет своим приватным ключом; диалект определяется сам.
     * Распаковка выполняется только после успешной проверки тега GCM.
     */
    public static function decrypt(
        string $ciphertext,
        string $private_key,
        int $max_plaintext_bytes = self::DEFAULT_MAX_PLAINTEXT,
        int $max_ciphertext_bytes = self::DEFAULT_MAX_CIPHERTEXT
    ): string {
        self::check_environment();

        if (
            $max_plaintext_bytes < 1
            || $max_ciphertext_bytes < 1
            || strlen($ciphertext) > $max_ciphertext_bytes
        ) {
            throw new PurrCryptException('Invalid size limit or ciphertext too large');
        }

        $packet = self::decode_base64(self::decode_animal($ciphertext));
        if (strlen($packet) < self::PUBLIC_KEY_BYTES + self::TAG_BYTES) {
            throw new PurrCryptException('Invalid encrypted packet');
        }

        // Пакет: 33 байта SEC1, затем зашифрованные данные и 16 байт тега.
        $ephemeral_key = self::import_public_point(substr($packet, 0, self::PUBLIC_KEY_BYTES));
        $encrypted = substr($packet, self::PUBLIC_KEY_BYTES, -self::TAG_BYTES);
        $tag = substr($packet, -self::TAG_BYTES);
        $recipient_key = self::import_private_key($private_key);
        [$encryption_key, $nonce] = self::derive_key_material($ephemeral_key, $recipient_key);

        $compressed = @openssl_decrypt(
            $encrypted,
            self::AES,
            $encryption_key,
            OPENSSL_RAW_DATA,
            $nonce,
            $tag,
            ''
        );

        // Пустая строка и false — разные результаты. Не заменять на if (!$compressed).
        if ($compressed === false) {
            throw new PurrCryptException('Authentication failed');
        }

        $plaintext = @gzuncompress($compressed, $max_plaintext_bytes);
        if ($plaintext === false || strlen($plaintext) > $max_plaintext_bytes) {
            throw new PurrCryptException('Invalid compressed data or plaintext exceeds configured limit');
        }

        return $plaintext;
    }

    /*--------------------------------------------------*/
    /**
     * Кодирует произвольные байты в звуки животных, без шифрования.
     * Как и Rust, оставляет один пробел после последнего слова.
     */
    public static function encode_animal(string $data, string $dialect = self::CAT): string
    {
        self::check_dialect($dialect);

        $words = self::get_tables()[$dialect]['encode'];
        $length = strlen($data);
        $result = '';
        $offset = 0;

        // 24 бита разбиваются на четыре группы по 6 бит.
        for (; $offset + 2 < $length; $offset += 3) {
            $packed = (ord($data[$offset]) << 16)
                | (ord($data[$offset + 1]) << 8)
                | ord($data[$offset + 2]);

            $result .= $words[0][$packed >> 18] . ' '
                . $words[1][($packed >> 12) & 63] . ' '
                . $words[2][($packed >> 6) & 63] . ' '
                . $words[3][$packed & 63] . ' ';
        }

        // Остаток у PurrCrypt не такой, как в Base64: 5/6/5 или 4/4 бита.
        $remaining = $length - $offset;
        if ($remaining === 2) {
            $packed = (ord($data[$offset]) << 8) | ord($data[$offset + 1]);
            $result .= $words[0][$packed >> 11] . ' '
                . $words[1][($packed >> 5) & 63] . ' '
                . $words[2][$packed & 31] . ' ';
        } elseif ($remaining === 1) {
            $packed = ord($data[$offset]);
            $result .= $words[0][$packed >> 4] . ' '
                . $words[1][$packed & 15] . ' ';
        }

        return $result;
    }

    /*--------------------------------------------------*/
    /**
     * Восстанавливает байты из канонических слов Cat/Dog.
     * Проверяет позиции и разрядность хвоста; намеренно строже Rust.
     */
    public static function decode_animal(string $content): string
    {
        $content = rtrim($content, " \t\n\r\v\f");
        if ($content === '') {
            return '';
        }

        $tables = self::get_tables();
        $cat_words = $tables[self::CAT]['decode'];
        $dog_words = $tables[self::DOG]['decode'];
        $length = strlen($content);
        $result = '';
        $values = [];
        $offset = 0;

        // Не используем explode(): на больших пакетах массив слов дорог по памяти.
        while ($offset < $length) {
            $end = strpos($content, ' ', $offset);
            if ($end === false) {
                $end = $length;
            }

            $word_length = $end - $offset;
            if ($word_length < 3 || $word_length > 12) {
                throw new PurrCryptException('Invalid animal word');
            }

            $word = substr($content, $offset, $word_length);
            $position = count($values);
            $value = $cat_words[$position][$word] ?? $dog_words[$position][$word] ?? null;
            if ($value === null) {
                throw new PurrCryptException('Invalid animal word or position');
            }

            $values[] = $value;
            if ($position === 3) {
                $packed = ($values[0] << 18) | ($values[1] << 12)
                    | ($values[2] << 6) | $values[3];
                $result .= chr(($packed >> 16) & 255)
                    . chr(($packed >> 8) & 255)
                    . chr($packed & 255);
                $values = [];
            }

            $offset = $end + 1;
        }

        // В хвосте старшие и младшие группы могут занимать меньше 6 бит.
        if (count($values) === 3 && $values[0] <= 31 && $values[2] <= 31) {
            $packed = ($values[0] << 11) | ($values[1] << 5) | $values[2];
            $result .= chr($packed >> 8) . chr($packed & 255);
        } elseif (count($values) === 2 && $values[0] <= 15 && $values[1] <= 15) {
            $result .= chr(($values[0] << 4) | $values[1]);
        } elseif ($values !== []) {
            throw new PurrCryptException('Invalid animal word tail');
        }

        return $result;
    }

    /*--------------------------------------------------*/
    /** Проверяет имя диалекта до обращения к таблицам. */
    private static function check_dialect(string $dialect): void
    {
        if (!isset(self::PATTERNS[$dialect])) {
            throw new PurrCryptException('Dialect must be cat or dog');
        }
    }

    /*--------------------------------------------------*/
    /**
     * Один раз строит таблицы всех 64 значений для каждого шаблона.
     * Обратная таблица заменяет регулярные выражения оригинального Rust.
     */
    private static function get_tables(): array
    {
        if (self::$tables !== null) {
            return self::$tables;
        }

        $tables = [];
        foreach (self::PATTERNS as $dialect => $patterns) {
            foreach ($patterns as $position => $letters) {
                for ($value = 0; $value < 64; $value++) {
                    // Первые две буквы всегда кодируют по два бита (1–4 повтора).
                    $word = str_repeat($letters[0], ($value >> 4) + 1)
                        . str_repeat($letters[1], (($value >> 2) & 3) + 1);

                    if (strlen($letters) === 4) {
                        // Четырёхбуквенный шаблон: последние два бита по одному.
                        $word .= str_repeat($letters[2], (($value >> 1) & 1) + 1)
                            . str_repeat($letters[3], ($value & 1) + 1);
                    } else {
                        $word .= str_repeat($letters[2], ($value & 3) + 1);
                    }

                    $tables[$dialect]['encode'][$position][$value] = $word;
                    $tables[$dialect]['decode'][$position][$word] = $value;
                }
            }
        }

        self::$tables = $tables;

        return $tables;
    }

    /*--------------------------------------------------*/
    /** Создаёт ключ secp256k1 средствами OpenSSL, не собственной арифметикой. */
    private static function generate_ec_key(): OpenSSLAsymmetricKey
    {
        $key = @openssl_pkey_new([
            'private_key_type' => OPENSSL_KEYTYPE_EC,
            'curve_name' => self::CURVE,
        ]);

        if ($key === false) {
            throw new PurrCryptException('EC key generation failed');
        }

        return $key;
    }

    /*--------------------------------------------------*/
    /** Возвращает координаты точки и, если доступен, приватный скаляр. */
    private static function get_ec_details(OpenSSLAsymmetricKey $key): array
    {
        $details = openssl_pkey_get_details($key);
        if (
            $details === false
            || ($details['ec']['curve_name'] ?? '') !== self::CURVE
            || !isset($details['ec']['x'], $details['ec']['y'])
        ) {
            throw new PurrCryptException('Invalid secp256k1 key');
        }

        return $details['ec'];
    }

    /*--------------------------------------------------*/
    /** Дополняет координату или скаляр нулями слева до 32 байтов. */
    private static function pad_ec_component(string $value): string
    {
        if (strlen($value) > self::SCALAR_BYTES || $value === '') {
            throw new PurrCryptException('Invalid EC component');
        }

        return str_pad($value, self::SCALAR_BYTES, "\0", STR_PAD_LEFT);
    }

    /*--------------------------------------------------*/
    /** Сжимает точку SEC1: префикс 02/03 по чётности Y и 32 байта X. */
    private static function compress_public_point(array $ec): string
    {
        $x = self::pad_ec_component($ec['x']);
        $y = self::pad_ec_component($ec['y']);
        $prefix = 2 | (ord($y[self::SCALAR_BYTES - 1]) & 1);

        return chr($prefix) . $x;
    }

    /*--------------------------------------------------*/
    /** Декодирует только канонический стандартный Base64, с корректным padding. */
    private static function decode_base64(string $value): string
    {
        $bytes = base64_decode($value, true);
        if ($bytes === false || base64_encode($bytes) !== $value) {
            throw new PurrCryptException('Invalid canonical Base64');
        }

        return $bytes;
    }

    /*--------------------------------------------------*/
    /** Проверяет длину скаляра и его принадлежность диапазону [1, n-1]. */
    private static function validate_scalar(string $scalar): void
    {
        if (
            strlen($scalar) !== self::SCALAR_BYTES
            || $scalar === str_repeat("\0", self::SCALAR_BYTES)
            || strcmp($scalar, hex2bin(self::ORDER_HEX)) >= 0
        ) {
            throw new PurrCryptException('Invalid private scalar');
        }
    }

    /*--------------------------------------------------*/
    /** Собирает короткий DER TLV; длинная форма длины здесь не требуется. */
    private static function der(int $tag, string $data): string
    {
        $length = strlen($data);
        if ($length >= 128) {
            throw new LogicException('Unexpected DER length');
        }

        return chr($tag) . chr($length) . $data;
    }

    /*--------------------------------------------------*/
    /** Упаковывает бинарный DER в PEM, который понимает PHP OpenSSL. */
    private static function pem(string $label, string $der): string
    {
        return "-----BEGIN $label-----\n"
            . chunk_split(base64_encode($der), 64, "\n")
            . "-----END $label-----\n";
    }

    /*--------------------------------------------------*/
    /** Импортирует сжатую (33 байта) или несжатую (65 байт) точку SEC1. */
    private static function import_public_point(string $sec1): OpenSSLAsymmetricKey
    {
        $length = strlen($sec1);
        $is_compressed = $length === 33 && in_array(ord($sec1[0]), [2, 3], true);
        $is_uncompressed = $length === 65 && ord($sec1[0]) === 4;

        if (!$is_compressed && !$is_uncompressed) {
            throw new PurrCryptException('Invalid SEC1 public key');
        }

        // Структура SubjectPublicKeyInfo: id-ecPublicKey (1.2.840.10045.2.1), secp256k1 (1.3.132.0.10).
        $algorithm = hex2bin('301006072a8648ce3d020106052b8104000a');
        // Первый байт BIT STRING — число неиспользуемых битов, здесь ноль.
        $der = self::der(0x30, $algorithm . self::der(0x03, "\0" . $sec1));
        $key = @openssl_pkey_get_public(self::pem('PUBLIC KEY', $der));

        if ($key === false) {
            throw new PurrCryptException('Invalid public point');
        }

        self::get_ec_details($key);

        return $key;
    }

    /*--------------------------------------------------*/
    /** Импортирует 32-байтный приватный скаляр через ECPrivateKey (RFC 5915). */
    private static function import_private_key(string $base64): OpenSSLAsymmetricKey
    {
        $scalar = self::decode_base64(trim($base64));
        self::validate_scalar($scalar);

        // INTEGER 1, OCTET STRING со скаляром, [0] с OID кривой. Q = dG вычисляет OpenSSL.
        $der = self::der(
            0x30,
            "\x02\x01\x01" . self::der(0x04, $scalar) . hex2bin('a00706052b8104000a')
        );
        $key = @openssl_pkey_get_private(self::pem('EC PRIVATE KEY', $der));

        if ($key === false) {
            throw new PurrCryptException('Private key import failed');
        }

        self::get_ec_details($key);

        return $key;
    }

    /*--------------------------------------------------*/
    /**
     * Повторяет ECDH и HKDF-SHA256 из keys.rs.
     *
     * @return array{0: string, 1: string} Бинарные AES-ключ и nonce.
     */
    private static function derive_key_material(
        OpenSSLAsymmetricKey $public_key,
        OpenSSLAsymmetricKey $private_key
    ): array {
        // Аргументы PHP: сначала чужой публичный, затем свой приватный ключ.
        $shared_secret = @openssl_pkey_derive($public_key, $private_key, self::SCALAR_BYTES);
        if ($shared_secret === false || strlen($shared_secret) !== self::SCALAR_BYTES) {
            throw new PurrCryptException('ECDH failed');
        }

        // hash_hkdf делает и Extract, и Expand. Повторный вызов с тем же salt
        // даёт тот же PRK; разные info разделяют назначение ключа и nonce.
        $encryption_key = hash_hkdf('sha256', $shared_secret, 32, 'encryption key', self::SALT);
        $nonce = hash_hkdf('sha256', $shared_secret, self::NONCE_BYTES, 'nonce', self::SALT);

        return [$encryption_key, $nonce];
    }
}
