<?php
declare(strict_types=1);
require_once dirname(__DIR__) . '/PurrCrypt.php';

// Ключи в этом примере одноразовые. В приложении храните их раздельно.
$recipient = PurrCrypt::generate_key_pair();
$packet = PurrCrypt::encrypt('Hello, world!', $recipient['public'], PurrCrypt::CAT);
$message = PurrCrypt::decrypt($packet, $recipient['private']);
echo $message, PHP_EOL;
