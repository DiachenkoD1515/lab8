import os
import tempfile
from src.auth_service import compute_session_hash, read_config_file, verify_token


def run_demo():
    with tempfile.TemporaryDirectory() as tmp:
        safe_dir = os.path.join(tmp, "configs")
        os.makedirs(safe_dir, exist_ok=True)
        cfg_file = os.path.join(safe_dir, "app.conf")
        with open(cfg_file, "w", encoding="utf-8") as f:
            f.write("mode=production\n")

        secret_outside = os.path.join(tmp, "secret.txt")
        with open(secret_outside, "w", encoding="utf-8") as f:
            f.write("DB_PASSWORD=super_secret_password_123\n")

        _ = read_config_file(safe_dir, "app.conf")
        try:
            read_config_file(safe_dir, os.path.join("..", "secret.txt"))
            raise AssertionError("Traversal should have been blocked")
        except PermissionError:
            pass

        tok = compute_session_hash("alice", "admin", b"test-key-32-bytes-long-1234567")
        assert verify_token(tok, tok) is True


if __name__ == "__main__":
    for _ in range(200):
        run_demo()
    print("Done 200 iterations (remediated).")
