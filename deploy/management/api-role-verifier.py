"""Supply psql with a PostgreSQL SCRAM-SHA-256 verifier on standard input."""
import base64
import hashlib
import hmac
import re
import secrets
from pathlib import Path

passwords = re.findall(r"^API_DB_PASSWORD=([0-9a-f]{64})$", Path(".env").read_text(), re.M)
if len(passwords) != 1:
    raise SystemExit("Missing or duplicate management database credential")
salt = secrets.token_bytes(16)
iterations = 4096
key = hashlib.pbkdf2_hmac("sha256", passwords[0].encode(), salt, iterations)
stored_key = hashlib.sha256(hmac.digest(key, b"Client Key", "sha256")).digest()
server_key = hmac.digest(key, b"Server Key", "sha256")
def b64(value):
    return base64.b64encode(value).decode("ascii")
print(f"\\set api_verifier 'SCRAM-SHA-256${iterations}:{b64(salt)}${b64(stored_key)}:{b64(server_key)}'")
