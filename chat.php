<?php
declare(strict_types=1);

/* PurrCrypt chat lab. Не использовать для реальных личных сообщений. */
ini_set('display_errors', '0');
require_once __DIR__ . '/PurrCrypt.php';

/* Локальные параметры демонстрации; файл не входит в репозиторий. */
$config_file = __DIR__ . '/chat.config.php';
$config = is_file($config_file) ? require $config_file : null;
if (!is_array($config) || !is_string($config['endpoint'] ?? null) ||
    !is_string($config['operator_hash'] ?? null) ||
    !preg_match('/^[a-f0-9]{64}$/D', $config['operator_hash']) ||
    !filter_var($config['endpoint'], FILTER_VALIDATE_URL) ||
    parse_url($config['endpoint'], PHP_URL_SCHEME) !== 'https' ||
    parse_url($config['endpoint'], PHP_URL_HOST) === 'example.invalid' ||
    parse_url($config['endpoint'], PHP_URL_PATH) === null ||
    parse_url($config['endpoint'], PHP_URL_USER) !== null ||
    parse_url($config['endpoint'], PHP_URL_PASS) !== null ||
    parse_url($config['endpoint'], PHP_URL_QUERY) !== null ||
    parse_url($config['endpoint'], PHP_URL_FRAGMENT) !== null) {
    http_response_code(503);
    header('Cache-Control: no-store');
    exit('Configure chat.config.php first. See README.');
}
define('OPERATOR_KEY_HASH', $config['operator_hash']);
define('CHAT_URL', $config['endpoint']);
unset($config, $config_file);
const ROOM_TTL = 7200;
const MAX_TEXT = 2048;
const MAX_CIPHER = 65536;
const MAX_MESSAGES = 100;
const MAX_ROOM_BYTES = 8000000;

header('Cache-Control: no-store, private');
header('X-Content-Type-Options: nosniff');
header('Referrer-Policy: no-referrer');
header('X-Frame-Options: DENY');

final class ChatError extends RuntimeException {}

/*--------------------------------------------------*/
// Случайный идентификатор; все значения передаются только в теле POST.
function random_hex(int $bytes = 32): string
{
    return bin2hex(random_bytes($bytes));
}

/*--------------------------------------------------*/
// Диагностика хранится вне каталога, доступного по HTTP.
function storage(): string
{
    $root = realpath((string) ($_SERVER['DOCUMENT_ROOT'] ?? ''));
    $temp = realpath(sys_get_temp_dir());
    if ($root === false || $temp === false) {
        throw new ChatError('Storage is unavailable', 503);
    }
    $dir = $temp . '/purrcrypt-chat-' . substr(hash('sha256', __DIR__), 0, 24);
    if ($dir === $root || str_starts_with($dir, rtrim($root, DIRECTORY_SEPARATOR) . DIRECTORY_SEPARATOR)) {
        throw new ChatError('Storage must be outside document root', 503);
    }
    if (!is_dir($dir) && !@mkdir($dir, 0700) && !is_dir($dir)) {
        throw new ChatError('Cannot create private storage', 503);
    }
    if (is_link($dir) || realpath($dir) !== $dir || (fileperms($dir) & 0077) !== 0) {
        throw new ChatError('Unsafe storage permissions', 503);
    }
    return $dir;
}

/*--------------------------------------------------*/
// Сессия браузера нужна только оператору чата; Android её не использует.
function browser_session(): void
{
    ini_set('session.use_strict_mode', '1');
    ini_set('session.use_only_cookies', '1');
    session_name('PURRCHATLAB');
    session_set_cookie_params(['lifetime' => 0, 'path' => rtrim(dirname(parse_url(CHAT_URL, PHP_URL_PATH)), '/') . '/',
        'secure' => true, 'httponly' => true, 'samesite' => 'Strict']);
    session_start();
    $_SESSION['csrf'] ??= random_hex();
}

/*--------------------------------------------------*/
// Один процесс меняет состояние комнаты за раз. Запись через rename защищает от частичных файлов.
function room_transaction(string $id, callable $callback, ?array $initial = null): mixed
{
    if (!preg_match('/\A[0-9a-f]{32}\z/D', $id)) {
        throw new ChatError('Invalid room', 400);
    }
    $path = storage() . '/' . $id;
    if ($initial !== null && !@mkdir($path, 0700)) {
        throw new ChatError('Cannot create room', 503);
    }
    if (!is_dir($path) || is_link($path)) {
        throw new ChatError('Room not found or expired', 404);
    }
    $lock = @fopen($path . '/lock', 'c+b');
    if ($lock === false || !flock($lock, LOCK_EX)) {
        if (is_resource($lock)) fclose($lock);
        throw new ChatError('Storage is unavailable', 503);
    }
    try {
        $state_path = $path . '/state.json';
        if ($initial !== null) {
            $room = $initial;
        } else {
            $raw = @file_get_contents($state_path, false, null, 0, MAX_ROOM_BYTES + 1);
            if ($raw === false || strlen($raw) > MAX_ROOM_BYTES) {
                throw new ChatError('Room not found or expired', 404);
            }
            $room = json_decode($raw, true, 32, JSON_THROW_ON_ERROR);
        }
        if ($room['expires'] < time()) {
            @unlink($state_path);
            throw new ChatError('Room expired; create a new invitation', 410);
        }
        $before = $room;
        $result = $callback($room);
        if ($initial !== null || $before !== $room) {
            $raw = json_encode($room, JSON_THROW_ON_ERROR | JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);
            if (strlen($raw) > MAX_ROOM_BYTES) throw new ChatError('Room storage limit reached', 409);
            $tmp = tempnam($path, 'write-');
            if ($tmp === false) throw new ChatError('Storage write failed', 503);
            try {
                if (!chmod($tmp, 0600) || file_put_contents($tmp, $raw) !== strlen($raw) || !rename($tmp, $state_path)) {
                    throw new ChatError('Storage write failed', 503);
                }
            } finally {
                if (is_file($tmp)) @unlink($tmp);
            }
        }
        return $result;
    } finally {
        flock($lock, LOCK_UN);
        fclose($lock);
    }
}

/*--------------------------------------------------*/
// Удаляет данные старой комнаты; lock-файл остаётся до очередной уборки.
function close_room(string $id): void
{
    if (!preg_match('/\A[0-9a-f]{32}\z/D', $id)) return;
    $path = storage() . '/' . $id;
    if (!is_dir($path) || is_link($path)) return;
    $lock = @fopen($path . '/lock', 'c+b');
    if ($lock !== false) {
        if (flock($lock, LOCK_EX)) {
            @unlink($path . '/state.json');
            flock($lock, LOCK_UN);
        }
        fclose($lock);
    }
}

/*--------------------------------------------------*/
// Ленивая уборка: хостинг без cron. Не удаляем комнату, которой пользуются.
function cleanup(): void
{
    $now = time();
    $count = 0;
    foreach (new DirectoryIterator(storage()) as $entry) {
        if (!$entry->isDir() || $entry->isLink() || !preg_match('/\A[0-9a-f]{32}\z/D', $entry->getFilename())) continue;
        if (++$count > 1000) break;
        $path = $entry->getPathname();
        // Комнаты живут ровно два часа с момента создания. Запас на текущие запросы.
        if ($entry->getMTime() > $now - ROOM_TTL - 3600) continue;
        $lock = @fopen($path . '/lock', 'c+b');
        if ($lock === false) continue;
        if (flock($lock, LOCK_EX | LOCK_NB)) {
            $file = $path . '/state.json';
            $raw = @file_get_contents($file, false, null, 0, MAX_ROOM_BYTES + 1);
            $old = $raw === false ? null : json_decode($raw, true);
            if (!is_array($old) || ($old['expires'] ?? 0) < $now - 3600) {
                @unlink($file);
                foreach (glob($path . '/write-*') ?: [] as $tmp) @unlink($tmp);
                // Не удаляем lock из-под другого процесса. Оставшийся пустой каталог безопасен.
            }
            flock($lock, LOCK_UN);
        }
        fclose($lock);
    }
}

/*--------------------------------------------------*/
// Поля запроса проверяются до криптографических операций.
function field(array $data, string $name, int $limit): string
{
    $value = $data[$name] ?? null;
    if (!is_string($value) || strlen($value) > $limit) throw new ChatError('Invalid field: ' . $name, 400);
    return $value;
}

/*--------------------------------------------------*/
// Сравнивает хеш предъявленного токена без утечки по времени.
function token_matches(string $candidate, string $digest): bool
{
    return preg_match('/\A[0-9a-f]{64}\z/D', $candidate) === 1 && hash_equals($digest, hash('sha256', $candidate));
}

/*--------------------------------------------------*/
// Вычисляет отпечаток двоичного публичного ключа.
function fingerprint(string $key): string
{
    $raw = base64_decode($key, true);
    if ($raw === false || strlen($raw) !== 33 || base64_encode($raw) !== $key || !in_array(ord($raw[0]), [2, 3], true)) {
        throw new ChatError('Invalid public key', 400);
    }
    return strtoupper(hash('sha256', $raw));
}

/*--------------------------------------------------*/
// Принимает только известные диалекты.
function dialect(array $data): string
{
    $value = field($data, 'dialect', 3);
    if (!in_array($value, ['cat', 'dog'], true)) throw new ChatError('Invalid dialect', 400);
    return $value;
}

/*--------------------------------------------------*/
// Проверяет размер и корректность UTF-8 для чата.
function check_plain(string $text): string
{
    if ($text === '' || strlen($text) > MAX_TEXT || preg_match('//u', $text) !== 1) {
        throw new ChatError('Message must be UTF-8, 1–2048 bytes', 400);
    }
    return $text;
}

/*--------------------------------------------------*/
// Расшифровывает пакет с лимитом для демонстрации.
function open_packet(string $packet, string $key, int $limit = MAX_TEXT): string
{
    try {
        return PurrCrypt::decrypt($packet, $key, $limit, MAX_CIPHER);
    } catch (Throwable $e) {
        throw new ChatError('Cannot authenticate/decrypt packet', 400);
    }
}

/*--------------------------------------------------*/
// Разбирает JSON подтверждения после расшифровки.
function proof_json(string $packet, string $key): array
{
    $decoded = json_decode(open_packet($packet, $key, 1024), true);
    if (!is_array($decoded)) throw new ChatError('Invalid handshake packet', 400);
    return $decoded;
}

/*--------------------------------------------------*/
// Запрещает обмен до подтверждения комнаты.
function ensure_active(array $room): void
{
    if ($room['status'] !== 'active') throw new ChatError('Pairing not approved', 409);
}

/*--------------------------------------------------*/
// Серверный журнал: только публичные сведения, challenge-пакеты и одна пара сообщений.
function diagnostic(array $room): array
{
    $pair = [];
    foreach ($room['messages'] as $message) {
        if (!isset($pair[$message['from']])) $pair[$message['from']] = $message;
    }
    return ['protocol' => 'purrcrypt-chat-lab/1', 'side' => 'php', 'room' => $room['id'],
        'status' => $room['status'], 'handshake' => $room['handshake'],
        'serverPublic' => $room['serverPublic'], 'serverFingerprint' => fingerprint($room['serverPublic']),
        'clientPublic' => $room['clientPublic'] ?? null,
        'clientFingerprint' => isset($room['clientPublic']) ? fingerprint($room['clientPublic']) : null,
        'messages' => array_values($pair)];
}

/*--------------------------------------------------*/
// Возвращает только сведения, доступные выбранной стороне.
function room_view(array $room, bool $browser): array
{
    $view = ['room' => $room['id'], 'status' => $room['status'], 'expires' => $room['expires'],
        'serverFingerprint' => fingerprint($room['serverPublic']),
        'clientFingerprint' => isset($room['clientPublic']) ? fingerprint($room['clientPublic']) : null];
    if ($browser) $view['messages'] = $room['messages'];
    return $view;
}

/*--------------------------------------------------*/
// Создание комнаты, отправка и подтверждение доступны только с CSRF-токеном браузера.
function browser_action(array $data, string $action): array
{
    browser_session();
    if (!hash_equals($_SESSION['csrf'], field($data, 'csrf', 64))) {
        session_write_close();
        throw new ChatError('Invalid browser session', 403);
    }
    if ($action === 'login') {
        if (!hash_equals(OPERATOR_KEY_HASH, hash('sha256', field($data, 'password', 128)))) {
            session_write_close();
            throw new ChatError('Invalid operator key', 403);
        }
        session_regenerate_id(true);
        $_SESSION['operator'] = true;
        session_write_close();
        return ['status' => 'none'];
    }
    if (empty($_SESSION['operator'])) {
        session_write_close();
        if ($action === 'view') return ['status' => 'locked'];
        throw new ChatError('Operator login required', 403);
    }
    $id = $_SESSION['room'] ?? '';
    if ($action === 'create') {
        if ($id !== '') close_room($id);
        cleanup();
        $keys = PurrCrypt::generate_key_pair();
        $id = random_hex(16);
        $invite = random_hex();
        $room = ['id' => $id, 'expires' => time() + ROOM_TTL, 'status' => 'waiting',
            'serverPublic' => $keys['public'], 'serverPrivate' => $keys['private'],
            'inviteHash' => hash('sha256', $invite), 'messages' => [], 'handshake' => []];
        $view = room_transaction($id, fn(array &$r) => room_view($r, true), $room);
        $_SESSION['room'] = $id;
        $view['invite'] = ['protocol' => 'purrcrypt-chat-lab/1', 'room' => $id, 'invite' => $invite,
            'serverPublic' => $keys['public'], 'endpoint' => CHAT_URL];
        session_write_close();
        return $view;
    }
    if ($action === 'close') {
        if ($id !== '') close_room($id);
        unset($_SESSION['room']);
        session_write_close();
        return ['status' => 'none'];
    }
    session_write_close();
    if ($id === '') return ['status' => 'none'];
    return room_transaction($id, function (array &$room) use ($action, $data): array {
        switch ($action) {
            case 'view': return room_view($room, true);
            case 'approve':
                if ($room['status'] !== 'review') throw new ChatError('No pending pairing', 409);
                if (!hash_equals(fingerprint($room['clientPublic']), field($data, 'fingerprint', 64))) {
                    throw new ChatError('Fingerprint changed', 409);
                }
                $room['status'] = 'active';
                $room['handshake']['approvedAt'] = gmdate('c');
                return room_view($room, true);
            case 'send':
                ensure_active($room);
                if (count($room['messages']) >= MAX_MESSAGES) throw new ChatError('Room message limit reached', 409);
                $plain = check_plain(field($data, 'text', MAX_TEXT));
                $mode = dialect($data);
                $room['messages'][] = ['id' => count($room['messages']) + 1, 'from' => 'php', 'at' => gmdate('c'),
                    'dialect' => $mode, 'plain' => $plain, 'cipher' => PurrCrypt::encrypt($plain, $room['clientPublic'], $mode, MAX_TEXT)];
                return room_view($room, true);
            case 'log': return diagnostic($room);
        }
        throw new ChatError('Unknown action', 400);
    });
}

/*--------------------------------------------------*/
// Android получает токен только после расшифровки первого challenge сервером.
function device_action(array $data, string $action): array
{
    $id = field($data, 'room', 32);
    return room_transaction($id, function (array &$room) use ($action, $data): array {
        if ($action === 'join') {
            if ($room['status'] !== 'waiting' || !token_matches(field($data, 'invite', 64), $room['inviteHash'] ?? '')) {
                throw new ChatError('Invalid or used invitation', 403);
            }
            $public = field($data, 'public', 44);
            fingerprint($public);
            $packet = field($data, 'proof', MAX_CIPHER);
            $hello = proof_json($packet, $room['serverPrivate']);
            if (($hello['type'] ?? '') !== 'hello' || ($hello['room'] ?? '') !== $room['id'] ||
                ($hello['public'] ?? '') !== $public || (!is_string($hello['nonce'] ?? null) || !preg_match('/\A[0-9a-f]{64}\z/D', $hello['nonce']))) {
                throw new ChatError('Invalid hello', 400);
            }
            $token = random_hex();
            $nonce = random_hex();
            $response = PurrCrypt::encrypt(json_encode(['type' => 'challenge', 'room' => $room['id'],
                'echo' => $hello['nonce'], 'nonce' => $nonce, 'public' => $room['serverPublic']], JSON_THROW_ON_ERROR), $public);
            $room['clientPublic'] = $public;
            $room['tokenHash'] = hash('sha256', $token);
            $room['challengeHash'] = hash('sha256', $nonce);
            unset($room['inviteHash']);
            $room['status'] = 'challenge';
            $room['handshake'] = ['helloCipher' => $packet, 'challengeCipher' => $response, 'helloVerified' => true, 'joinedAt' => gmdate('c')];
            return room_view($room, false) + ['token' => $token, 'challenge' => $response];
        }
        if (!token_matches(field($data, 'token', 64), $room['tokenHash'] ?? '')) throw new ChatError('Unauthorized', 403);
        switch ($action) {
            case 'confirm':
                if ($room['status'] !== 'challenge') throw new ChatError('Challenge already used', 409);
                $packet = field($data, 'proof', MAX_CIPHER);
                $proof = proof_json($packet, $room['serverPrivate']);
                if (($proof['type'] ?? '') !== 'confirm' || ($proof['room'] ?? '') !== $room['id'] ||
                    !is_string($proof['nonce'] ?? null) || !token_matches($proof['nonce'], $room['challengeHash'])) {
                    throw new ChatError('Challenge mismatch', 400);
                }
                unset($room['challengeHash']);
                $room['status'] = 'review';
                $room['handshake']['confirmCipher'] = $packet;
                $room['handshake']['challengeVerified'] = true;
                $room['handshake']['confirmedAt'] = gmdate('c');
                return room_view($room, false);
            case 'poll':
                $cursor = $data['after'] ?? 0;
                if (!is_int($cursor) || $cursor < 0 || $cursor > MAX_MESSAGES) throw new ChatError('Invalid cursor', 400);
                $messages = [];
                if ($room['status'] === 'active') {
                    foreach ($room['messages'] as $m) {
                        if ($m['id'] <= $cursor || $m['from'] !== 'php') continue;
                        unset($m['plain']);
                        $messages[] = $m;
                    }
                }
                return room_view($room, false) + ['messages' => $messages];
            case 'send':
                ensure_active($room);
                if (count($room['messages']) >= MAX_MESSAGES) throw new ChatError('Room message limit reached', 409);
                $packet = field($data, 'cipher', MAX_CIPHER);
                // Один и тот же зашифрованный пакет нельзя повторно доставить в комнате.
                foreach ($room['messages'] as $m) {
                    if ($m['from'] === 'android' && hash_equals($m['cipher'], $packet)) throw new ChatError('Duplicate packet', 409);
                }
                $mode = dialect($data);
                $plain = check_plain(open_packet($packet, $room['serverPrivate']));
                $m = ['id' => count($room['messages']) + 1, 'from' => 'android', 'at' => gmdate('c'),
                    'dialect' => $mode, 'plain' => $plain, 'cipher' => $packet];
                $room['messages'][] = $m;
                unset($m['plain'], $m['cipher']);
                return $m;
        }
        throw new ChatError('Unknown action', 400);
    });
}

/*--------------------------------------------------*/
// API и UI в одном файле; клиент Android никогда не получает открытый текст с сервера.
if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    header('Content-Type: application/json; charset=UTF-8');
    try {
        if (!str_starts_with(strtolower($_SERVER['CONTENT_TYPE'] ?? ''), 'application/json')) throw new ChatError('JSON required', 415);
        $raw = file_get_contents('php://input', false, null, 0, 100000);
        if ($raw === false || strlen($raw) >= 100000) throw new ChatError('Request too large', 413);
        $data = json_decode($raw, true, 16, JSON_THROW_ON_ERROR);
        if (!is_array($data)) throw new ChatError('Invalid request', 400);
        $action = field($data, 'action', 24);
        $role = field($data, 'role', 10);
        $result = match ($role) {
            'browser' => browser_action($data, $action),
            'android' => device_action($data, $action),
            default => throw new ChatError('Invalid role', 400),
        };
        echo json_encode(['ok' => true, 'data' => $result], JSON_THROW_ON_ERROR | JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);
    } catch (ChatError $e) {
        http_response_code($e->getCode() ?: 400);
        echo json_encode(['ok' => false, 'error' => $e->getMessage()], JSON_UNESCAPED_UNICODE);
    } catch (JsonException $e) {
        http_response_code(400);
        echo '{"ok":false,"error":"Invalid JSON"}';
    } catch (Throwable $e) {
        http_response_code(500);
        echo '{"ok":false,"error":"Internal error: check PHP/OpenSSL and private temp directory"}';
    }
    exit;
}
if ($_SERVER['REQUEST_METHOD'] !== 'GET') { http_response_code(405); exit; }
browser_session();
$csrf = $_SESSION['csrf'];
session_write_close();
$nonce = base64_encode(random_bytes(18));
header("Content-Security-Policy: default-src 'none'; script-src 'nonce-$nonce'; style-src 'nonce-$nonce'; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'");
?>
<!doctype html>
<html lang="ru"><head><meta charset="UTF-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>PurrCrypt / chat lab</title>
<style nonce="<?= $nonce ?>">
*{box-sizing:border-box}body{margin:0;background:#f5f4f6;color:#26232b;font:15px/1.5 system-ui,sans-serif}main{max-width:1440px;margin:auto;padding:24px}h1{font-size:24px;margin:0}h2{font-size:17px;margin:0 0 12px}header{display:flex;justify-content:space-between;align-items:center;gap:12px;flex-wrap:wrap}.muted{color:#66616d;font-size:13px}nav{display:flex;gap:8px;margin:20px 0}button,select,textarea{font:inherit}button{background:#fff;border:1px solid #cbc7d0;border-radius:7px;padding:8px 14px;cursor:pointer;color:inherit}button.primary,button.active{background:#59466f;color:white;border-color:#59466f}button:disabled{opacity:.45;cursor:default}section{background:white;border:1px solid #dedbe2;border-radius:10px;padding:18px}textarea{width:100%;border:1px solid #cbc7d0;border-radius:6px;padding:10px;resize:vertical;min-height:84px}#invite{font:13px/1.5 monospace;min-height:160px}.actions{display:flex;gap:8px;flex-wrap:wrap;align-items:center;margin:12px 0}.finger{overflow-wrap:anywhere;font:13px/1.5 monospace;margin:4px 0 14px}.columns{display:grid;grid-template-columns:minmax(0,1fr) minmax(0,1fr);gap:12px;margin-bottom:12px}.stream{height:52vh;min-height:220px;overflow:auto;border-top:1px solid #e3e0e5;padding-top:8px}.entry{padding:10px 0;border-bottom:1px solid #e3e0e5}.entry small{display:block;color:#6a6570;font-size:12px;margin-bottom:5px}.entry pre{white-space:pre-wrap;overflow-wrap:anywhere;margin:0;font:13px/1.5 monospace}.plain{white-space:pre-wrap;overflow-wrap:anywhere}.error{color:#8a2331}.hidden{display:none}.compose{display:flex;gap:8px;align-items:flex-end}.compose textarea{flex:1}.compose select{padding:8px}.hint{margin:8px 0 16px}@media(max-width:650px){main{padding:12px}.columns{grid-template-columns:1fr}.stream{height:34vh}.compose{flex-wrap:wrap}.compose textarea{flex-basis:100%}}
</style></head><body><main>
<header><div><h1>PurrCrypt / chat lab</h1><div class="muted">PHP ↔ Android · тестовый обмен · не для личных данных</div></div><div id="status" role="status">Подключение...</div></header>
<section id="login" class="hidden"><h2>Доступ оператора</h2><p class="muted">Введите ключ оператора, созданный при настройке чата.</p><div class="actions"><input id="password" type="password" autocomplete="off" aria-label="Ключ оператора"><button id="login_button" class="primary">Войти</button></div></section>
<nav id="navigation" class="hidden"><button id="pair_tab" class="active">Сопряжение</button><button id="chat_tab">Чат</button><button id="log">Выгрузить лог</button></nav>
<section id="pair" class="hidden"><h2>Сопряжение</h2><p class="hint">Создайте приглашение и передайте его телефону лично. После рукопожатия сравните отпечаток Android с экраном телефона и подтвердите связь.</p>
<div class="actions"><button id="create" class="primary">Новое приглашение</button><button id="close">Закрыть комнату</button></div>
<label for="invite">Приглашение (одноразовое)</label><textarea id="invite" readonly placeholder="После создания комнаты здесь появится JSON"></textarea>
<div class="actions"><button id="copy">Копировать</button><button id="download">Скачать файл</button></div>
<div class="muted">Отпечаток PHP / SHA-256</div><div class="finger" id="server_fp">—</div><div class="muted">Отпечаток Android / SHA-256</div><div class="finger" id="client_fp">—</div><button id="approve" class="primary" disabled>Отпечаток совпадает — открыть чат</button><p class="muted">Комната действует 2 часа. При закрытии данные удаляются. Если обновить страницу, уже выданное приглашение не показывается повторно.</p></section>
<div id="chat" class="hidden"><div class="columns"><section><h2>Расшифрованные сообщения</h2><div id="plain" class="stream"></div></section><section><h2>Исходный шифротекст</h2><div id="cipher" class="stream"></div></section></div><section class="compose"><textarea id="message" placeholder="Hello, world!" maxlength="2048"></textarea><select id="dialect" aria-label="Диалект"><option value="cat">Cat</option><option value="dog">Dog</option></select><button id="send" class="primary" disabled>Отправить</button></section></div>
<p id="error" class="error" role="alert"></p><p class="muted">Лог включает публичные ключи, шифрованное рукопожатие и первое сообщение каждого направления с открытым текстом. Не передавайте приглашение посторонним.</p>
</main><script nonce="<?= $nonce ?>">
'use strict';
const csrf = <?= json_encode($csrf, JSON_HEX_TAG | JSON_HEX_AMP | JSON_HEX_APOS | JSON_HEX_QUOT) ?>;
const $ = id => document.getElementById(id);
let view = {status:'locked'}, busy = false, last_signature = '', selected_tab='pair';
/*--------------------------------------------------*/
// Браузер работает только с API этого сайта.
async function api(action, fields = {}) {
    if (location.protocol !== 'https:' && !['127.0.0.1', 'localhost'].includes(location.hostname)) {
        throw Error('Откройте чат по HTTPS.');
    }
    const response = await fetch(location.pathname, {
        method: 'POST',
        credentials: 'same-origin',
        headers: {'Content-Type': 'application/json'},
        body: JSON.stringify({role: 'browser', action, csrf, ...fields})
    });
    const result = await response.json();
    if (!response.ok || !result.ok) {
        throw Error(result.error || 'HTTP ' + response.status);
    }
    return result.data;
}

/*--------------------------------------------------*/
// Переключает экран сопряжения и сообщений.
function tab(name) {
    selected_tab = name;
    $('pair').classList.toggle('hidden', name !== 'pair');
    $('chat').classList.toggle('hidden', name !== 'chat');
    $('pair_tab').classList.toggle('active', name === 'pair');
    $('chat_tab').classList.toggle('active', name === 'chat');
}

/*--------------------------------------------------*/
// Обе колонки строятся из одного списка, поэтому номера сообщений совпадают.
function show(data) {
    const previous_status = view.status;
    view = data;
    const locked = data.status === 'locked';
    $('login').classList.toggle('hidden', !locked);
    $('navigation').classList.toggle('hidden', locked);
    if (locked) {
        $('pair').classList.add('hidden');
        $('chat').classList.add('hidden');
    } else if (previous_status === 'locked') {
        tab('pair');
    }
    const status_names = {
        locked: 'Требуется вход', none: 'Нет комнаты', waiting: 'Ожидание Android',
        challenge: 'Рукопожатие', review: 'Сверьте отпечатки', active: 'Чат открыт'
    };
    $('status').textContent = status_names[data.status] || data.status;
    $('server_fp').textContent = data.serverFingerprint || '—';
    $('client_fp').textContent = data.clientFingerprint || '—';
    $('approve').disabled = data.status !== 'review';
    $('send').disabled = data.status !== 'active';
    $('log').disabled = data.status === 'none';
    if (data.invite) {
        $('invite').value = JSON.stringify(data.invite, null, 2);
    } else if (data.status !== 'waiting') {
        $('invite').value = '';
    }
    const messages = data.messages || [];
    const signature = (data.room || '') + ':' + messages.length;
    if (signature !== last_signature) {
        last_signature = signature;
        for (const column_id of ['plain', 'cipher']) {
            const target = $(column_id);
            target.replaceChildren();
            for (const message of messages) {
                const item = document.createElement('div');
                item.className = 'entry';
                const label = document.createElement('small');
                const recipient = message.from === 'php' ? 'android' : 'php';
                label.textContent = '#' + message.id + ' · ' + message.from + ' → ' + recipient
                    + ' · ' + message.dialect + ' · ' + message.at;
                const text = document.createElement(column_id === 'cipher' ? 'pre' : 'div');
                text.className = 'plain';
                text.textContent = column_id === 'cipher' ? message.cipher : message.plain;
                item.append(label, text);
                target.append(item);
            }
            target.scrollTop = target.scrollHeight;
        }
    }
    if (data.status === 'active' && previous_status !== 'active') {
        tab('chat');
    }
}

/*--------------------------------------------------*/
// Сохраняет приглашение или диагностический журнал в JSON.
function download(name, text) {
    const link = document.createElement('a');
    const url = URL.createObjectURL(new Blob([text], {type: 'application/json'}));
    link.href = url;
    link.download = name;
    link.click();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
}

/*--------------------------------------------------*/
// Операции интерфейса выполняются по одной, чтобы не конфликтовать с опросом.
async function task(action) {
    if (busy) return;
    busy = true;
    $('error').textContent = '';
    try {
        await action();
    } catch (error) {
        $('error').textContent = error.message;
    } finally {
        busy = false;
    }
}

$('login_button').onclick = () => task(async () => {
    const password = $('password').value;
    show(await api('login', {password}));
    $('password').value = '';
    show(await api('view'));
});
$('pair_tab').onclick = () => tab('pair');
$('chat_tab').onclick = () => tab('chat');
$('create').onclick = () => task(async () => {
    if (view.status !== 'none' && !confirm('Закрыть старую комнату и создать новую?')) return;
    show(await api('create'));
    tab('pair');
});
$('close').onclick = () => task(async () => {
    if (confirm('Удалить комнату и историю?')) {
        show(await api('close'));
        tab('pair');
    }
});
$('approve').onclick = () => task(async () => {
    show(await api('approve', {fingerprint: view.clientFingerprint}));
});
$('copy').onclick = () => task(async () => {
    if ($('invite').value) await navigator.clipboard.writeText($('invite').value);
});
$('download').onclick = () => {
    if ($('invite').value) download('purrcrypt-invite.json', $('invite').value);
};
$('send').onclick = () => task(async () => {
    const text = $('message').value;
    if (new TextEncoder().encode(text).length > 2048) throw Error('Не более 2048 байтов UTF-8');
    show(await api('send', {text, dialect: $('dialect').value}));
    $('message').value = '';
});
$('log').onclick = () => task(async () => {
    if (confirm('Лог содержит открытый текст. Скачать?')) {
        download('purrcrypt-php-log.json', JSON.stringify(await api('log'), null, 2));
    }
});

/*--------------------------------------------------*/
// Опрос состояния комнаты раз в две секунды.
async function poll() {
    if (!busy) {
        busy = true;
        try {
            show(await api('view'));
        } catch (error) {
            $('error').textContent = error.message;
        } finally {
            busy = false;
        }
    }
    setTimeout(poll, 2000);
}
poll();
</script></body></html>
