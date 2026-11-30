# SQLite-backed JWKS server (Python)

Stores RSA private keys encrypted with AES-GCM in SQLite. Uses the environment variable `NOT_MY_KEY`; needs 16, 24, or 32 bytes encoded as hex, base64, or raw UTF-8.

## Run

```sh
python -m pip install -r requirements.txt
export NOT_MY_KEY="0123456789abcdef0123456789abcdef"
python main.py