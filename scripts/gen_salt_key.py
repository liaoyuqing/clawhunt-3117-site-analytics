#!/usr/bin/env python3
"""Generate the required SALT_AT_REST_KEY for the Redis salt envelope.

This is NOT the daily salt and must not be reused as one: the salt itself is
still generated per UTC day and stored only in Redis (envelope-encrypted).
The key is a required deployment secret, exactly 32 bytes, encoded as urlsafe
base64.  Keep it in the deployment secret store / .env, never in the repo, and
keep it separate from DATABASE_URL.  A malformed or missing key aborts startup.

    python scripts/gen_salt_key.py            # base64url key only
    python scripts/gen_salt_key.py --dotenv   # SALT_AT_REST_KEY=<key>
"""
from __future__ import annotations

import argparse
import base64
import os


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dotenv", action="store_true", help="print an env line")
    args = parser.parse_args()
    key = base64.urlsafe_b64encode(os.urandom(32)).decode("ascii")
    print(f"SALT_AT_REST_KEY={key}" if args.dotenv else key)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
