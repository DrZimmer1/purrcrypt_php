# Создаёт ключ оператора и его SHA-256. Запускать локально, не на хостинге.
import hashlib
import secrets

key = secrets.token_hex(32)
print("Operator key (keep private):", key)
print("operator_hash:", hashlib.sha256(key.encode("ascii")).hexdigest())
