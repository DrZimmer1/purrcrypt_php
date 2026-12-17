"""Локальная проверка PHP-чата с нативным Python-модулем PurrCrypt."""
import base64
import hashlib
import http.client
import json
from pathlib import Path
import re
import secrets
import shutil
import socket
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, str(Path(sys.argv[1]).resolve()))
import purrcrypt

root = Path(__file__).resolve().parents[1]
checks = 0


# Сравниваем состояние, ответы HTTP и фактически расшифрованные байты.
def check(condition, description):
    global checks
    if not condition:
        raise AssertionError(description)
    checks += 1


# Запускаем временную копию, не затрагивая действующий чат и его ключи.
with tempfile.TemporaryDirectory(prefix='purrcrypt-chat-test-') as temporary:
    directory = Path(temporary)
    for name in ('PurrCrypt.php', 'chat.php'):
        shutil.copyfile(root / name, directory / name)
    password = secrets.token_hex(32)
    digest = hashlib.sha256(password.encode()).hexdigest()
    (directory / 'chat.config.php').write_text(
        "<?php return ['endpoint'=>'https://localhost/chat.php',"
        f"'operator_hash'=>'{digest}'];", encoding='utf-8')
    with socket.socket() as listener:
        listener.bind(('127.0.0.1', 0))
        port = listener.getsockname()[1]
    server = subprocess.Popen(['php', '-d', 'session.save_path=' + str(directory),
                               '-d', 'sys_temp_dir=' + str(directory.parent),
                               '-S', f'127.0.0.1:{port}', '-t', str(directory)],
                              stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    cookie = ''
    csrf = ''

    # HTTP используется только в локальном тесте; cookie передаём явно.
    def request(body=None, browser=False, expected=200):
        global cookie
        connection = http.client.HTTPConnection('127.0.0.1', port, timeout=10)
        headers = {'Cookie': cookie} if browser and cookie else {}
        try:
            if body is None:
                connection.request('GET', '/chat.php', headers=headers)
            else:
                headers['Content-Type'] = 'application/json'
                connection.request('POST', '/chat.php', json.dumps(body), headers)
            response = connection.getresponse()
            payload = response.read().decode('utf-8')
            if browser and response.getheader('Set-Cookie'):
                cookie = response.getheader('Set-Cookie').split(';', 1)[0]
            check(response.status == expected, f'HTTP {response.status}: {payload[:120]}')
            if body is None:
                return payload
            result = json.loads(payload)
            check(result['ok'] == (expected == 200), 'Статус JSON')
            return result.get('data')
        finally:
            connection.close()

    def browser_action(action, expected=200, **fields):
        return request(dict(role='browser', action=action, csrf=csrf, **fields), True, expected)

    def android_action(action, expected=200, **fields):
        return request(dict(role='android', action=action, room=room, **fields), False, expected)

    try:
        for attempt in range(50):
            try:
                page = request(browser=True)
                break
            except OSError:
                time.sleep(0.1)
        else:
            raise RuntimeError('PHP server did not start')
        csrf = re.search(r'const csrf = "([a-f0-9]+)";', page)[1]
        check(browser_action('view')['status'] == 'locked', 'Оператор не авторизован')
        browser_action('login', password='incorrect', expected=403)
        browser_action('login', password=password)
        invite = browser_action('create')['invite']
        room = invite['room']
        keys = purrcrypt.generate_keypair()
        server_key = invite['serverPublic']
        nonce = secrets.token_hex(32)
        hello = json.dumps(dict(type='hello', room=room, public=keys['public'], nonce=nonce)).encode()
        proof = purrcrypt.encrypt(hello, server_key, 'cat')
        joined = android_action('join', invite=invite['invite'], public=keys['public'], proof=proof)
        token = joined['token']
        android_action('join', invite=invite['invite'], public=keys['public'], proof=proof, expected=403)
        challenge = json.loads(purrcrypt.decrypt(joined['challenge'], keys['private']))
        check(challenge['echo'] == nonce and challenge['public'] == server_key, 'Ответ challenge')
        browser_action('send', text='Hello, world!', dialect='cat', expected=409)
        confirm = json.dumps(dict(type='confirm', room=room, nonce=challenge['nonce'])).encode()
        review = android_action('confirm', token=token, proof=purrcrypt.encrypt(confirm, server_key, 'dog'))
        check(review['status'] == 'review', 'Ожидание подтверждения')
        fingerprint = hashlib.sha256(base64.b64decode(keys['public'])).hexdigest().upper()
        browser_action('approve', fingerprint='0'*64, expected=409)
        check(browser_action('approve', fingerprint=fingerprint)['status'] == 'active', 'Комната активна')
        for dialect in ('cat', 'dog'):
            message = 'Hello, world! Привет'
            packet = purrcrypt.encrypt(message.encode(), server_key, dialect)
            android_action('send', token=token, cipher=packet, dialect=dialect)
            android_action('send', token=token, cipher=packet, dialect=dialect, expected=409)
            received = browser_action('view')['messages'][-1]
            check(received['plain'] == message and received['cipher'] == packet, 'Android → PHP')
            reply = browser_action('send', text='Hello, world!', dialect=dialect)['messages'][-1]
            polled = android_action('poll', token=token, after=reply['id']-1)['messages'][0]
            check('plain' not in polled and polled['cipher'] == reply['cipher'], 'Android получает только пакет')
            check(purrcrypt.decrypt(polled['cipher'], keys['private']) == b'Hello, world!', 'PHP → Android')
        diagnostic = browser_action('log')
        check(len(diagnostic['messages']) == 2 and diagnostic['handshake']['challengeVerified'], 'Журнал')
        serialized = json.dumps(diagnostic)
        check(all(secret not in serialized for secret in (password, token, invite['invite'], keys['private'])), 'Нет секретов в журнале')
        browser_action('close')
        print(f'CHAT_HTTP=PASS ({checks} assertions)')
    finally:
        server.terminate()
        server.wait(timeout=5)
