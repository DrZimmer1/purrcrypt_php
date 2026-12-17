"""HTTP-проверки демостраницы. PHP CLI нужен только на машине разработчика."""

import contextlib
import http.client
import json
import pathlib
import socket
import subprocess
import time
import urllib.parse


ROOT = pathlib.Path(__file__).resolve().parents[1]


def request(port, fields=None, path='/demo.php'):
    """Возвращает статус, заголовки и тело ответа в UTF-8."""
    with contextlib.closing(http.client.HTTPConnection('127.0.0.1', port, timeout=10)) as conn:
        if fields is None:
            conn.request('GET', path)
        else:
            body = urllib.parse.urlencode(fields)
            conn.request('POST', path, body, {'Content-Type': 'application/x-www-form-urlencoded'})
        response = conn.getresponse()
        return response.status, dict(response.getheaders()), response.read().decode('utf-8')


def main():
    """Запускает локальный PHP-сервер для проверки обычных и ошибочных запросов."""
    with socket.socket() as sock:
        sock.bind(('127.0.0.1', 0))
        port = sock.getsockname()[1]

    server = subprocess.Popen(
        ['php', '-S', f'127.0.0.1:{port}', '-t', str(ROOT)],
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )
    checks = {}
    try:
        for _ in range(50):
            try:
                status, headers, body = request(port)
                break
            except OSError:
                time.sleep(0.1)
        else:
            raise RuntimeError('PHP server did not start')

        checks['GET demo'] = status == 200 and 'Оба направления: данные совпадают' in body
        checks['no-store and CSP'] = (
            'no-store' in headers.get('Cache-Control', '')
            and "default-src 'none'" in headers.get('Content-Security-Policy', '')
        )
        for dialect in ('cat', 'dog'):
            payload = 'Hello Привет 🐾 <script>alert(1)</script>'
            status, _, body = request(port, {'message': payload, 'dialect': dialect})
            checks[f'POST {dialect}'] = status == 200 and 'Оба направления: данные совпадают' in body
            checks[f'escaped {dialect}'] = '&lt;script&gt;alert(1)&lt;/script&gt;' in body and '<script>alert(1)</script>' not in body

        status, _, body = request(port, {'message': '', 'dialect': 'cat'})
        checks['empty message'] = status == 200 and 'Оба направления: данные совпадают' in body

        bad_cases = {
            'invalid dialect': {'message': 'hello', 'dialect': 'fox'},
            'oversized message': {'message': 'x' * 4097, 'dialect': 'cat'},
            'oversized UTF-8': {'message': '🐱' * 1025, 'dialect': 'cat'},
            'array input': {'message[]': 'x', 'dialect': 'cat'},
            'missing message': {'dialect': 'cat'},
        }
        for name, fields in bad_cases.items():
            status, _, body = request(port, fields)
            checks[name] = status == 400 and 'Допустимо до 4096 байт' in body

        status, _, body = request(port, path='/selftest.php')
        checks['HTTP self-test'] = status == 200 and json.loads(body)['ok'] is True
        print(json.dumps({'checks': checks, 'total': len(checks), 'ok': all(checks.values())}, indent=2))
        if not all(checks.values()):
            raise SystemExit(1)
    finally:
        server.terminate()
        server.wait(timeout=5)


if __name__ == '__main__':
    main()
