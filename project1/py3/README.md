# SQLite-backed JWKS server (Python)

This directory contains the Python implementation of the JWKS server. It stores RSA private keys in `totally_not_my_privateKeys.db` in the current working directory, using the required SQLite `keys(kid, key, exp)` schema. On first startup, it creates one expired key and one key valid for at least an hour; subsequent starts reuse the persisted keys.

## Run

```sh
python -m pip install -r requirements.txt
python main.py
