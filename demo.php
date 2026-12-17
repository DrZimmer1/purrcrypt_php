<?php

declare(strict_types=1);

require_once __DIR__ . '/PurrCrypt.php';

header('Content-Type: text/html; charset=utf-8');
header('Cache-Control: no-store, private');
header('X-Content-Type-Options: nosniff');
header('Referrer-Policy: no-referrer');
header("Content-Security-Policy: default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'");

/*--------------------------------------------------*/
/** Экранирует пользовательский текст перед выводом в HTML. */
function escape_html(string $value): string
{
    return htmlspecialchars($value, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
}

$message = 'Hello, world!';
$dialect = PurrCrypt::CAT;
$result = null;
$error = null;

try {
    if (($_SERVER['REQUEST_METHOD'] ?? 'GET') === 'POST') {
        // Демонстрация ограничена 4 КБ (4096 байт), реальные ключи здесь не принимаются.
        $input = $_POST['message'] ?? null;
        $selected_dialect = $_POST['dialect'] ?? null;
        if (
            !is_string($input) || strlen($input) > 4096
            || !is_string($selected_dialect)
            || !in_array($selected_dialect, [PurrCrypt::CAT, PurrCrypt::DOG], true)
        ) {
            throw new InvalidArgumentException('Допустимо до 4096 байт текста и один из двух диалектов.');
        }
        $message = $input;
        $dialect = $selected_dialect;
    }

    // Две независимые стороны, свежие одноразовые демонстрационные ключи.
    $client = PurrCrypt::generate_key_pair();
    $server = PurrCrypt::generate_key_pair();
    $request = PurrCrypt::encrypt($message, $server['public'], $dialect);
    $received = PurrCrypt::decrypt($request, $server['private']);

    $reply = 'Сервер получил: ' . $received;
    $response = PurrCrypt::encrypt($reply, $client['public'], $dialect);
    $confirmed = PurrCrypt::decrypt($response, $client['private']);

    $result = [
        'client_public' => $client['public'],
        'server_public' => $server['public'],
        'request' => $request,
        'received' => $received,
        'response' => $response,
        'confirmed' => $confirmed,
        'animal' => PurrCrypt::encode_animal($message, $dialect),
        'ok' => $received === $message && $confirmed === $reply,
    ];
} catch (InvalidArgumentException $exception) {
    http_response_code(400);
    $error = $exception->getMessage();
} catch (Throwable $exception) {
    // В публичной странице не раскрываем внутренние ошибки OpenSSL.
    http_response_code(500);
    $error = 'Операция не выполнена. Проверьте окружение отдельным selftest.php.';
}

$snippets = [
    'Создание ключей' => <<<'CODE'
require_once __DIR__ . '/PurrCrypt.php';

$keys = PurrCrypt::generate_key_pair();
$public_key = $keys['public'];
$private_key = $keys['private'];
// Приватный ключ хранится только у владельца.
CODE,
    'Шифрование и расшифровка' => <<<'CODE'
$ciphertext = PurrCrypt::encrypt(
    'Hello, world!',
    $public_key,
    PurrCrypt::CAT
);

$plaintext = PurrCrypt::decrypt($ciphertext, $private_key);
CODE,
    'Импорт ключа из Rust' => <<<'CODE'
// Файл .key должен находиться вне публичной директории.
$private_key = trim(file_get_contents('/safe/path/alice.key'));
$public_key = PurrCrypt::public_from_private($private_key);
CODE,
    'Просто мяуканье (не шифрование!)' => <<<'CODE'
$animal = PurrCrypt::encode_animal('Hello!', PurrCrypt::DOG);
$original = PurrCrypt::decode_animal($animal);
CODE,
    'Обработка ошибок' => <<<'CODE'
try {
    $plaintext = PurrCrypt::decrypt($ciphertext, $private_key);
} catch (PurrCryptException $exception) {
    // Не возвращаем клиенту секреты и внутренние ошибки.
    http_response_code(400);
    echo 'Invalid message';
}
CODE,
    'JSON и ограничения' => <<<'CODE'
$payload = json_encode(['message' => 'Hello, world!'], JSON_THROW_ON_ERROR);
$ciphertext = PurrCrypt::encrypt(
    $payload, $server_public_key, PurrCrypt::DOG,
    max_plaintext_bytes: 16_384
);
// На сервере: после проверки запроса и аутентификации.
$json = PurrCrypt::decrypt(
    $ciphertext, $server_private_key,
    max_plaintext_bytes: 16_384, max_ciphertext_bytes: 524_288
);
$data = json_decode($json, true, 512, JSON_THROW_ON_ERROR);
CODE,
];
?>
<!doctype html>
<html lang="ru">
<head>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <title>PurrCrypt PHP - примеры</title>
    <style>
        * { box-sizing: border-box; }

        body {
            margin: 0;
            background: #f7f7f8;
            color: #292633;
            font: 16px/1.6 system-ui, sans-serif;
        }

        main {
            max-width: 1050px;
            margin: auto;
            padding: 24px 20px 48px;
        }

        a { color: #59428e; }
        p { margin: 0 0 14px; }
        h1 { font-size: 2rem; margin: 0 0 12px; }
        h2 { font-size: 1.4rem; margin: 0 0 12px; }
        h3 { font-size: 1rem; margin: 0 0 8px; }

        header {
            display: flex;
            justify-content: space-between;
            align-items: center;
            flex-wrap: wrap;
            gap: 8px;
            padding-bottom: 16px;
            border-bottom: 1px solid #dedbe3;
        }

        .brand { font-size: 1.15rem; font-weight: 700; }
        .version, .note, footer { color: #615d6a; font-size: .9rem; }
        .hero { padding: 26px 0 12px; }
        .section { margin-top: 28px; }
        .exchange { margin: 22px 0 12px; }

        .grid {
            display: grid;
            grid-template-columns: repeat(2, minmax(0, 1fr));
            gap: 16px;
        }

        .panel {
            background: #fff;
            border: 1px solid #dedbe3;
            border-radius: 6px;
            padding: 20px;
            min-width: 0;
        }

        .warning {
            border-left: 3px solid #a06b22;
            padding: 8px 12px;
            background: #fff8eb;
            margin: 12px 0 18px;
        }

        label { display: block; margin: 14px 0 6px; font-weight: 600; }

        textarea, select {
            width: 100%;
            border: 1px solid #bdb9c7;
            border-radius: 4px;
            padding: 9px;
            background: #fff;
            color: inherit;
            font: inherit;
        }

        textarea { min-height: 100px; resize: vertical; }

        button {
            margin-top: 16px;
            padding: 9px 18px;
            border: 0;
            border-radius: 4px;
            color: #fff;
            background: #59428e;
            font: inherit;
            cursor: pointer;
        }

        :focus-visible { outline: 2px solid #59428e; outline-offset: 3px; }

        pre {
            margin: 0;
            padding: 12px;
            background: #f4f3f6;
            color: #292633;
            border: 1px solid #e4e1e8;
            border-radius: 4px;
            font: 13px/1.6 Consolas, monospace;
            overflow: auto;
            tab-size: 4;
        }

        pre.output {
            white-space: pre-wrap;
            overflow-wrap: anywhere;
            max-height: 210px;
        }

        .key { font: 13px/1.6 Consolas, monospace; overflow-wrap: anywhere; }
        .status { color: #16634b; font-weight: 600; padding: 14px 0; }
        footer { margin-top: 28px; border-top: 1px solid #dedbe3; padding-top: 12px; }

        @media (max-width: 700px) {
            main { padding: 16px 12px 32px; }
            .grid { grid-template-columns: 1fr; }
            .panel { padding: 14px; }
        }
    </style>
</head>
<body>
<main>
    <header><span class="brand">🐾 PurrCrypt / PHP</span><span class="version">v0.3.0 | PHP 8.4</span></header>
    <div class="hero">
        <h1>Примеры использования</h1>
        <p>PHP-порт PurrCrypt. Ниже можно проверить шифрование и расшифровку в обоих диалектах.</p>
        <p><a href="#playground">Попробовать</a> | <a href="#examples">Примеры кода</a> | <a href="https://github.com/vxfemboy/purrcrypt">Оригинальный Rust-проект</a></p>
    </div>
    <section class="panel" id="playground">
        <h2>Обмен сообщениями</h2>
        <p class="note">Все операции выполняются на сервере в одном PHP-запросе. Это имитация клиента и сервера, а не отдельные сетевые участники.</p>
        <p class="warning">Используйте только вымышленные сообщения. Текст отправляется этому серверу. Ключи создаются заново при каждом запросе; не вводите реальные секреты. На публичном сайте ограничьте доступ и частоту запросов.</p>
        <form method="post">
            <label for="message">Сообщение (до 4096 байт)</label>
            <textarea id="message" name="message" maxlength="4096"><?= escape_html($message) ?></textarea>
            <label for="dialect">Диалект</label>
            <select id="dialect" name="dialect">
                <option value="cat" <?= $dialect === PurrCrypt::CAT ? 'selected' : '' ?>>Cat (мяу)</option>
                <option value="dog" <?= $dialect === PurrCrypt::DOG ? 'selected' : '' ?>>Dog (гав)</option>
            </select>
            <button type="submit">Зашифровать и проверить</button>
        </form>
        <?php if ($error !== null): ?>
            <p class="warning" role="alert"><?= escape_html($error) ?></p>
        <?php elseif ($result !== null): ?>
            <h3 class="exchange">Клиент и сервер</h3>
            <div class="grid">
                <div><h3>Публичный ключ клиента</h3><p class="key"><?= escape_html($result['client_public']) ?></p></div>
                <div><h3>Публичный ключ сервера</h3><p class="key"><?= escape_html($result['server_public']) ?></p></div>
                <div><h3>Запрос клиента (<?= strlen($result['request']) ?> байт)</h3><pre class="output"><?= escape_html($result['request']) ?></pre></div>
                <div><h3>Что получил сервер</h3><pre class="output"><?= escape_html($result['received']) ?></pre></div>
                <div><h3>Ответ сервера (<?= strlen($result['response']) ?> байт)</h3><pre class="output"><?= escape_html($result['response']) ?></pre></div>
                <div><h3>Что получил клиент</h3><pre class="output"><?= escape_html($result['confirmed']) ?></pre></div>
            </div>
            <div class="status"><?= $result['ok'] ? 'Оба направления: данные совпадают' : 'Ошибка: данные не совпали' ?></div>
            <h3>Для сравнения: AnimalCipher без шифрования</h3>
            <pre class="output"><?= escape_html($result['animal']) ?></pre>
            <p class="note">Это только обратимое кодирование, секретности оно не даёт.</p>
        <?php endif; ?>
    </section>
    <section class="section" id="examples">
        <h2>Примеры кода</h2>
        <p class="note">Примеры используют PurrCrypt.php; переменные ключей передаются из вашего приложения. Отдельные фрагменты не являются готовым HTTP API.</p>
        <div class="grid">
            <?php foreach ($snippets as $title => $code): ?>
                <article class="panel"><h3><?= escape_html($title) ?></h3><pre><code><?= escape_html($code) ?></code></pre></article>
            <?php endforeach; ?>
        </div>
    </section>
    <footer>MIT | PurrCrypt PHP v0.3.0 | Криптография OpenSSL, без Composer. Совместимость проверяется тестами.</footer>
</main>
</body>
</html>
