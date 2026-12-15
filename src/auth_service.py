import hashlib
import hmac
import os
import secrets


def get_signing_key() -> bytes:
    env_val = os.environ.get("APP_SIGNING_KEY")
    if env_val:
        return env_val.encode("utf-8")
    return secrets.token_bytes(32)


def verify_token(user_token: str, expected_token: str) -> bool:
    return hmac.compare_digest(user_token.encode("utf-8"), expected_token.encode("utf-8"))


def read_config_file(base_dir: str, rel_name: str) -> str:
    if not rel_name or os.path.isabs(rel_name):
        raise ValueError("Invalid relative file name")
    base_real = os.path.realpath(base_dir)
    target_real = os.path.realpath(os.path.join(base_real, rel_name))
    if os.path.commonpath([base_real, target_real]) != base_real:
        raise PermissionError("Path traversal blocked outside base directory")
    if not os.path.isfile(target_real):
        raise FileNotFoundError("Target file does not exist")
    with open(target_real, "r", encoding="utf-8") as f:
        return f.read()


def compute_session_hash(username: str, role: str, secret_key: bytes = None) -> str:
    key = secret_key if secret_key is not None else get_signing_key()
    msg = f"{username}:{role}".encode("utf-8")
    return hmac.new(key, msg, hashlib.sha256).hexdigest()
