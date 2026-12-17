# PurrCrypt PHP

Порт [PurrCrypt](https://github.com/vxfemboy/purrcrypt) с Rust на PHP. Работает с ключами и сообщениями оригинала (Cat и Dog). Для шифрования используется OpenSSL: secp256k1, HKDF-SHA256 и AES-256-GCM.

Версия 0.3.0. PHP 8.4, лицензия MIT.

[English README](README.en.md) | [Заметки о портировании](docs/PORTING.ru.md) | [Безопасность](SECURITY.md) | [История изменений](CHANGELOG.md)

> Формат штатных сообщений оригинального Rust сохранён и проверен перекрёстными тестами. AnimalCipher сам по себе не шифрует данные.

В этой редакции собственные методы и переменные приведены к `snake_case`; имена публичных методов PHP изменились. Формат ключей, пакетов и JSON-протокол демонстрационного чата остались прежними.

## Проблематика

Rust — замечательный выбор для самостоятельной утилиты. Но как применить PurrCrypt в обычном клиент-серверном проекте, где сервер работает на PHP, а клиент может быть написан на Java, Python или C++? Хотелось сохранить криптографию оригинала и его забавное представление шифротекста (Cat/Dog), не разворачивая отдельный Rust-процесс на сервере.

Этот порт появился именно для такого сценария: библиотека работает непосредственно в PHP и совместима с [C++-портом](https://github.com/DrZimmer1/purrcrypt_cpp). Реальный обмен PHP ↔ Android проверен на сервере и телефоне. Это не заявление об абсолютной защищённости: аутентификация, хранение ключей и защита сетевого протокола остаются задачами приложения.

## Быстрый старт

Нужны PHP 8.4, расширения `openssl`, `hash`, `zlib` и поддержка secp256k1/AES-256-GCM. Composer, SSH, консоль, FFI и Rust на сервере не требуются.

1. Скопируйте `PurrCrypt.php` в проект, предпочтительно вне публичной директории сайта.
2. Для проверки хостинга положите `selftest.php` рядом и откройте его в браузере. Ожидаются девять `PASS` и `"ok": true`.
3. Для знакомства с API откройте `demo.php`. На странице есть форма, двусторонний обмен между тестовыми ключами и примеры вызова методов. Используйте вымышленные сообщения: обработка серверная.
4. После знакомства удалите публичные `demo.php` и `selftest.php` либо ограничьте доступ к ним. Для работы приложения нужен только `PurrCrypt.php`.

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

Каждое шифрование создаёт новую временную пару ключей, поэтому два шифротекста одного текста не обязаны совпадать. Правильность проверяется по расшифрованным байтам, не по внешнему виду мяуканья.

## Клиент и сервер

```text
        КЛИЕНТ                               СЕРВЕР
   +----------------+                   +----------------+
   | C.pub / C.key  |                   | S.pub / S.key  |
   +----------------+                   +----------------+
           |          доверенный обмен           |
           | ----------- C.pub ----------------> |
           | <---------- S.pub ----------------- |
           |                                     |
   encrypt(msg, S.pub) ---- HTTPS POST ------> decrypt(S.key)
           |                                     |
   decrypt(C.key) <-------- HTTPS response ---- encrypt(reply, C.pub)
           |                                     |
         ответ                                 запрос

   C.key и S.key не передаются. HTTPS остаётся обязательным.
```

```php
// Только учебная имитация двух сторон в одном PHP-процессе.
$client = PurrCrypt::generate_key_pair();
$server = PurrCrypt::generate_key_pair();

$request = PurrCrypt::encrypt('ping', $server['public'], PurrCrypt::CAT);
$received = PurrCrypt::decrypt($request, $server['private']);

$response = PurrCrypt::encrypt('pong: ' . $received, $client['public'], PurrCrypt::DOG);
$reply = PurrCrypt::decrypt($response, $client['private']);
```

В реальном приложении ключевые пары хранятся раздельно, а публичные ключи распределяются доверенным способом. Привязка ключей к пользователям, аутентификация и защита от повторной отправки относятся к протоколу приложения. Не используйте эту схему как готовый защищённый сетевой протокол.

## API

Все методы статические. Строки PHP здесь — последовательности байтов; текст не перекодируется. При штатных ошибках входа и криптографии библиотека выбрасывает `PurrCryptException`.

| Метод | Результат |
| --- | --- |
| `check_environment(): void` | Проверка расширений и алгоритмов |
| `generate_key_pair(): array` | `['public' => string, 'private' => string]` |
| `public_from_private(string $private_key): string` | Публичный ключ из приватного |
| `encrypt(string $plaintext, string $public_key, string $dialect = CAT, int $max_plaintext_bytes = 1048576): string` | Шифротекст Cat/Dog |
| `decrypt(string $ciphertext, string $private_key, int $max_plaintext_bytes = 1048576, int $max_ciphertext_bytes = 33554432): string` | Исходные байты; диалект определяется автоматически |
| `encode_animal(string $data, string $dialect = CAT): string` | Только кодирование |
| `decode_animal(string $content): string` | Только декодирование |

`CAT` и `DOG` — константы `PurrCrypt::CAT` и `PurrCrypt::DOG`. Имена параметров в этой версии используются и для именованных аргументов PHP.

### Ключи из Rust

```php
// Пример: путь должен указывать на приватное хранилище приложения.
$private_key = trim(file_get_contents('/safe/path/alice.key'));
$public_key = PurrCrypt::public_from_private($private_key);
```

Формат ключей — стандартный Base64: 32 байта приватного скаляра, 33 байта сжатой точки SEC1 для публичного ключа. При шифровании допускается также несжатый публичный ключ (65 байт). Файлы `.pub`/`.key` оригинала можно использовать без преобразования содержимого. Приватный ключ никогда не публикуется; файловый формат не является защищённым хранилищем.

### Только кодирование

```php
$words = PurrCrypt::encode_animal('Hello!', PurrCrypt::DOG);
$bytes = PurrCrypt::decode_animal($words);
```

Это не шифрование. Любой, кто знает формат, восстановит сообщение без ключа.

### JSON, лимиты и ошибки

```php
$payload = json_encode(['message' => 'Hello, world!'], JSON_THROW_ON_ERROR);
$ciphertext = PurrCrypt::encrypt(
    $payload, $server_public_key, PurrCrypt::CAT,
    max_plaintext_bytes: 16_384
);

// На сервере, после проверки запроса и аутентификации клиента.
try {
    $json = PurrCrypt::decrypt(
        $ciphertext, $server_private_key,
        max_plaintext_bytes: 16_384, max_ciphertext_bytes: 524_288
    );
    $data = json_decode($json, true, 512, JSON_THROW_ON_ERROR);
    // Далее: проверка структуры, авторизации и защита от повторных запросов.
} catch (PurrCryptException | JsonException $exception) {
    http_response_code(400);
    echo 'Invalid message';
}
```

Передавайте шифротекст в теле HTTPS POST, не в URL. Лимиты по умолчанию: 1 МБ (1 048 576 байт) исходного сообщения и 32 МБ (33 554 432 байта) входного шифротекста. Дополнительно учитывайте `memory_limit`, `post_max_size`, ограничения прокси и веб-сервера. AnimalCipher заметно увеличивает объём плохо сжимаемых данных; большие файлы не являются основным сценарием этого порта. Низкоуровневые `encode_animal`/`decode_animal` не ограничивают вход сами — задавайте предел на уровне приложения.

## Что внутри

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

Соль HKDF: `purrcrypt-salt`, info: `encryption key` и `nonce`. AAD пустой, nonce 12 байт выводится из ECDH и отдельно не передаётся. Криптография делегируется OpenSSL. Подробно о DER, ведущих нулях, порядке аргументов HKDF, нестандартных хвостах 5/6/5 и 4/4 бит и различиях Rust/PHP — в [заметках о портировании](docs/PORTING.ru.md).

## Проверки

Проверка совместимости использует оригинальный `purr` из коммита [`88c7e96`](https://github.com/vxfemboy/purrcrypt/tree/88c7e96eb9e5262952db71aa027ad4393794b2eb). Скрипт `cross_test.py` сравнивает расшифрованные байты в обоих направлениях, в том числе для пустых и бинарных сообщений. Протоколы прежних прогонов лежат в `tests/`. На PHP 8.4 с OpenSSL 3.5 проверены библиотека и HTTP-демонстрация. Финальный self-test повторён локально; версия до переименования проверена и на реальном хостинге.

Команды для разработчика (не для shared-хостинга):

```sh
php selftest.php
python3 tests/demo_smoke.py
python3 tests/cross_test.py /absolute/path/to/purr
```

Получение эталона при наличии Rust и интернета:

```sh
git clone https://github.com/vxfemboy/purrcrypt.git upstream-purrcrypt
cd upstream-purrcrypt
git checkout 88c7e96eb9e5262952db71aa027ad4393794b2eb
cargo build
cargo test
```

Оригинал не поставляется с Cargo.lock; для воспроизводимой сборки этого релиза в `tests/upstream-Cargo.lock` сохранён использованный lock-файл. Скопируйте его в каталог upstream как `Cargo.lock` и используйте `cargo build --locked` и `cargo test --locked` (для этого набора использовался Rust 1.100.1). Пакеты зависимостей не входят в этот архив.

## Лицензия и авторство

Порт: Copyright (c) 2026 DrZimmer. MIT разрешает коммерческое использование и включение в закрытые проекты без раскрытия их исходников при сохранении уведомлений об авторских правах и текста лицензии. По вопросам интеграции, поддержки и доработки: [Telegram](https://t.me/DrZimmer), DrZimmer@yandex.ru. Лицензии сторонних библиотек сохраняются.

MIT, см. [LICENSE](LICENSE). Сохранено уведомление оригинального PurrCrypt, Copyright (c) 2025 sad. Этот репозиторий — независимый порт, не официальный релиз исходного проекта; сведения об авторах — в [AUTHORS.md](AUTHORS.md). Тесты и их результаты находятся в `tests/`.

## Сетевой пример

Для проверки обмена с Android см. [демонстрационный чат](docs/CHAT.ru.md). Это тестовый стенд, не часть API библиотеки. C++/JNI/Python-порт публикуется отдельно как [purrcrypt_cpp](https://github.com/DrZimmer1/purrcrypt_cpp).

## Примеры запуска и ответов

`php examples/exchange.php` — ожидаемый вывод в [examples/output.txt](examples/output.txt). Веб-примеры: `demo.php` (формы и ответы), `chat.php` (рукопожатие, открытый текст и пакеты). `tests/rust-vectors.json` содержит настоящие тестовые пакеты и заведомо публичный тестовый приватный ключ (скаляр 1), не использовать в приложении. [tests/selftest-results.json](tests/selftest-results.json) — локальный результат; `tests/chat_smoke.py` проверяет HTTP-обмен с C++ через CPython: `python3 tests/chat_smoke.py /path/to/cpp/build`.

## Структура проекта

`docs/` — перенос и настройка чата; `examples/` — запуск и ожидаемый ответ; `tests/` — автоматические проверки и векторы; `tools/` — локальная генерация ключа; `.github/` — CI.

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

- `php.yml` — CI: синтаксис PHP и self-test.

**Корень**

- `.gitignore` — Исключения Git для локальных файлов и результатов сборки.
- `AUTHORS.md` — Сведения об авторах оригинала и порта.
- `CHANGELOG.md` — История изменений.
- `LICENSE` — MIT и уведомления об авторских правах.
- `PurrCrypt.php` — Самостоятельная библиотека PHP.
- `README.en.md` — Документация на английском.
- `README.md` — Основная документация на русском.
- `SECURITY.md` — Ограничения безопасности и канал для сообщений об уязвимостях.
- `chat.config.example.php` — Шаблон конфигурации без действующего адреса и секрета.
- `chat.php` — Веб-интерфейс, сопряжение и API диагностического чата.
- `demo.php` — Браузерные формы и примеры API.
- `selftest.php` — Автономная проверка PHP/OpenSSL через HTTP или CLI.

**docs/**

- `CHAT.en.md` — Настройка сетевого стенда на английском.
- `CHAT.ru.md` — Настройка сетевого стенда на русском.
- `PORTING.en.md` — Технические детали переноса на английский.
- `PORTING.ru.md` — Технические детали переноса на русский.

**examples/**

- `exchange.php` — Минимальный пример шифрования и расшифровки.
- `output.txt` — Ожидаемый открытый текст примеров.

**tests/**

- `bridge.php` — CLI-адаптер для перекрёстных тестов; не веб-API.
- `chat_smoke.py` — Локальный тест рукопожатия и сообщений с C++ CPython.
- `cross-results.json` — Фактический локальный результат перекрёстных тестов.
- `cross_test.py` — Сравнение результатов с оригинальным Rust.
- `demo-results.json` — Результат HTTP-тестов демостраницы.
- `demo_smoke.py` — Автоматические HTTP-тесты демостраницы.
- `rust-vectors.json` — Эталонные Rust-пакеты, открытый тестовый ключ и исходные байты.
- `selftest-results.json` — Результат девяти проверок локального PHP.
- `upstream-Cargo.lock` — Версии зависимостей оригинала для воспроизводимых тестов.

**tools/**

- `chat_key.py` — Генерация локального ключа оператора чата.
