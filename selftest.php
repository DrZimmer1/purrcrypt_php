<?php

declare(strict_types=1);

// Временная диагностика хостинга. После проверки удалите этот файл.
require_once __DIR__ . '/PurrCrypt.php';

if (PHP_SAPI !== 'cli') {
    header('Content-Type: application/json; charset=utf-8');
    header('Cache-Control: no-store');
}

$report = [
    'php' => PHP_VERSION,
    'openssl' => defined('OPENSSL_VERSION_TEXT') ? OPENSSL_VERSION_TEXT : null,
    'tests' => [],
];

/*--------------------------------------------------*/
/** Выполняет одну проверку и сохраняет результат в отчёте. */
function check(string $name, callable $test): void
{
    global $report;

    try {
        $report['tests'][$name] = $test() === true ? 'PASS' : 'FAIL';
    } catch (Throwable $exception) {
        $report['tests'][$name] = 'FAIL: ' . get_class($exception) . ': ' . $exception->getMessage();
    }
}

/*--------------------------------------------------*/
// Контрольные пакеты оригинала Rust. Скаляр d=1 известен всем и годится только для тестов.
$vectors = json_decode(<<<'JSON'
{
  "upstream_commit": "88c7e96eb9e5262952db71aa027ad4393794b2eb",
  "public": "Anm+Zn753LusVaBilc6HCwcCm/zbLc4o2VnygVsW+BeY",
  "private": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAE=",
  "plaintext_base64": "UHVyckNyeXB0IFJ1c3Qg4oaSIFBIUDog0J/RgNC40LLQtdGCIPCfkLHwn5C2AP8=",
  "cat": "mmew ppurrr nnnyyyyaa meeeooww mmeeewwww ppppuur nnyaa mmmmeeow meeeewww puur nnnyyaa mmeow mmew ppuurrrr nnyyaa mmmeoww mmeeeww ppuurrrr nnyyaa mmmmeeeow mmeeewww ppppuurrrr nyyyyaa mmmeeooww mmew ppppuurrrr nnnyaa mmmeeeeow mmewwww puurrrr nnnyyyaa meeeow mmeeeeww puurrr nnyyaa mmmmeeeow mmeeewww pppuurrr nnnnyyyyaa meeeoww mmeww ppurrrr nyaa meeeooww mmewwww pppuurrr nnnyyya mmmmeoww mmeeewww ppuurr nyyyyaa meoow mmeewww ppuur nnnnyyaa mmeooww mmeeeew puurr nnnyyyaa mmmeoow mmeeww pppurrrr nnnyyaa mmmeeoow mmeeew ppppuur nnyyyyaa mmmmeoow mmeeeeww ppppuurrr nnnyyyya mmmmeeeow mmewww puurrrr nnyyyaa mmmmeeooww mmeeewww puurr nya mmmmeow mmeeeew ppppuur nnyyyaa mmeeooww mmeeeewww puur nnyyaa mmmeeeeooww mmeeeww puurrr nnnnyya mmmmeooww mmeew pppuur nnyyyyaa mmeeeoow mmeewww pppuurr nnyyyya mmmmeoww meeeewww puurr nnnyaa mmmeoow meeeew purrrr nnyyaa mmeooww mmeeeew pppuur nnnyyaa meeeoow mmeewww ppuur nnnyyaa meeow mmeeeew pppuurrrr nnyyyaa meeeeoww mmeeeeww ppppuurr nnyaa mmeeooww mmewww ppuur nnnnyyyyaa mmmeeeeoww mmew ppurrr nnnyyyyaa mmmeoww mmew ppuurrr nnnyyyaa meeeooww meeeew ppuur nnyyyyaa mmmeeeeoow mmewww ppuur nnnnyyyyaa meeoow mmeeeew pppurrrr nnyyaa mmmeeeow mmeeeeww ppuurrrr nnnyya mmmmeeoow mmew ppuurrrr nnyyyyaa meeoow meeeew pppuur nnyyaa mmmeeeeow mmeeewwww pppuur nnyyaa meoow mmeww ppppuurrr nnnyaa meoww mmeew ppppuurrr nnnnyaa mmmeeow mmeeeww purrrr nyyyyaa mmmeooww mmeeeew ppuurrrr nnnyaa meoww meeeeww puur nyyyyaa meeoww mmew ppppuurrrr nyyyyaa meeeoww mmeeewwww puurr nnyya mmmmeeeeoww ",
  "dog": "wwof bbaarrkk arrrrff yyyiiiipp wwoooffff bbaarrk arrrrff yyyyiiip wwoofff baarrk aarrf yyyyiiipp wwoooffff bbbarrkk aarrrff yyyiiip wwoffff baark aaarrf yyyyiipp wwoooff barrkk arrrff yipppp wwoooofff bbbaark aaaarrrff yyiipp woooof bbarrkk arrrff yiippp wwofff barrk aaarrrrff yyippp wwofff bbbbaark aaaarff yyyiipppp wwoooff bbaarkk aarrrrff yyyippp wwoooof baarrkk arrff yyippp wwooof bbaark aaaarrrrff yyyiiiipppp wwof bbbarrk aaarrrrff yyiiipp wwooooff baark arrrrff yyiipppp wooooff bbbaarrk aaarrrff yyyiippp wwooofff baarkk arrrff yiiip wwoof bbarrkk aaarrff yipp wwooooff bbbbaark aaaarrrff yyyiiipppp wwoofff bbbaark aaaarrrrff yiipp wwoffff bbbaark aaaarrf yyyyip wooooff bbbaarrk aaarrrrff yyiiippp wwoooff bbaarkk aaarrrff yyyyiiippp wwooofff baark arrrf yyyiiiipppp wwoofff bbbaarrkk aaarrff yyyiip wwoooof bbbarrk aaaarrrrff yiipp wwoff bbbbaarkk aaarrrff yyyiiiippp wwofff bbbbaarrkk aaarrrff yyyyiipppp wwoooof barrkk aarff yyyyipp wwoooof baark aaarrrff yyyyiipppp woooofff baark arrrrff yyyyippp woooof bbbaarrk aarrff yiip wwof bbaark aaaarrff yyyyiiippp wwooooff baarrkk aarrff yipp wwoof bbaarkk aaarrf yyyiiiipppp wwoooof bbarrkk aarff yiiippp wwoff bbaark aarrrrff yyyyiipp wwoff bbbaarrk arrrff yyyiiiipp wwooff bbarrk aaarrrrff yiiiippp wwoffff bbbaarrk aaaarrff yiiiippp wwooofff baarkk aaarff yyiiippp woooof barrkk aarff yyip wwoooof bbbaarrk aaaarf yyyyiippp wwooooff bbbaarrk arrrrf yyyyip wwof bbbbaarrk aaaarrrrff yiiiip wwoooffff baark aaarrrff yyyiiipppp wwoooofff baarrk aarff yiipp wwofff bbbbarrkk aarf yyyyiiiipp "
}
JSON, true, 512, JSON_THROW_ON_ERROR);
$plaintext = base64_decode($vectors['plaintext_base64'], true);

check('environment', function () {
    PurrCrypt::check_environment();

    return true;
});

check('known public key', fn() => PurrCrypt::public_from_private($vectors['private']) === $vectors['public']);

foreach (['cat', 'dog'] as $dialect) {
    check('Rust -> PHP ' . $dialect, fn() => PurrCrypt::decrypt($vectors[$dialect], $vectors['private']) === $plaintext);

    check('PHP roundtrip ' . $dialect, function () use ($dialect, $plaintext) {
        $keys = PurrCrypt::generate_key_pair();
        $ciphertext = PurrCrypt::encrypt($plaintext, $keys['public'], $dialect);
        $empty_ciphertext = PurrCrypt::encrypt('', $keys['public'], $dialect);

        return PurrCrypt::public_from_private($keys['private']) === $keys['public']
            && PurrCrypt::decrypt($ciphertext, $keys['private']) === $plaintext
            && PurrCrypt::decrypt($empty_ciphertext, $keys['private']) === '';
    });
}

// Чужой ключ не должен расшифровывать контрольный пакет.
check('wrong key rejected', function () use ($vectors) {
    $keys = PurrCrypt::generate_key_pair();

    try {
        PurrCrypt::decrypt($vectors['cat'], $keys['private']);
    } catch (PurrCryptException $exception) {
        return true;
    }

    return false;
});

// Меняем один бит последнего байта тега GCM.
check('tampered tag rejected', function () use ($vectors) {
    $packet = base64_decode(PurrCrypt::decode_animal($vectors['dog']), true);
    $last_byte = strlen($packet) - 1;
    $packet[$last_byte] = chr(ord($packet[$last_byte]) ^ 1);
    $ciphertext = PurrCrypt::encode_animal(base64_encode($packet), 'dog');

    try {
        PurrCrypt::decrypt($ciphertext, $vectors['private']);
    } catch (PurrCryptException $exception) {
        return true;
    }

    return false;
});

check('decompression limit', function () use ($vectors) {
    try {
        PurrCrypt::decrypt($vectors['cat'], $vectors['private'], 1);
    } catch (PurrCryptException $exception) {
        return true;
    }

    return false;
});

$report['ok'] = count(array_filter($report['tests'], fn($result) => $result !== 'PASS')) === 0;

if (!$report['ok'] && PHP_SAPI !== 'cli') {
    http_response_code(500);
}

echo json_encode($report, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR) . "\n";

if (PHP_SAPI === 'cli' && !$report['ok']) {
    exit(1);
}
