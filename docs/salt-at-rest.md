# Salt-at-rest key and rotation

The daily visitor salt is runtime data: 32 random bytes generated lazily by the
first request of each UTC day and kept in Redis under
`site:analytics:salt:<YYYY-MM-DD>`.  The TTL ends 60 seconds after the next UTC
midnight; no background job or operator action creates or rotates it, and a
request for a new UTC day creates the new key.  If an existing key has no expiry
or a TTL shorter than the remaining seconds, the request path repairs it with
`EXPIRE`.  It is never an environment variable and never a fallback secret.  The
value stored in Redis is an AES-256-GCM envelope:

```text
v1:<key-id>:base64(nonce || AES-256-GCM(plaintext salt, key))
```

There are two distinct values in this design:

- `SALT_AT_REST_KEY` is the AES-256-GCM **envelope key**.  It protects the salt
  while it sits in Redis and is used only by `SaltCipher`.
- the daily salt used by `visitor_id` is the independently generated 32-byte
  random value.  It is not the AES key, is not derived from it, and is never
  stored outside the envelope.  `test_envelope_key_is_not_the_daily_salt`
  asserts the two byte strings differ.

`key-id` is `sha256(key)[:8]` (8 lowercase hex characters).  The id is not
secret and only selects the key.  Unknown ids, bad tags, legacy envelopes
without an id and malformed payloads are never treated as plaintext.

## Required key

`SALT_AT_REST_KEY` is required and must decode to exactly 32 bytes (64 hex
characters or urlsafe base64).  It is deliberately **not** derived from
`DATABASE_URL`: the envelope key and the database credential are independent,
so a database credential leak does not expose the Redis salt envelope and there
is no secret reuse through HKDF.  Generate it once:

```bash
python scripts/gen_salt_key.py --dotenv >> .env
```

`create_app()` calls `require_salt_at_rest_key()` before building the app.  A
missing key prints an actionable `application startup aborted: SALT_AT_REST_KEY
is required ... generate one with python scripts/gen_salt_key.py` message and
exits; a malformed key reports the 32-byte requirement.  The key belongs in the
deployment secret manager or `.env`, never in the repository.

## Rotation contract

### Standard rotation: new key plus previous key

1. Generate a new `SALT_AT_REST_KEY` and put the old value in
   `SALT_AT_REST_KEY_PREVIOUS`.  Deploy once.
2. New writes use the new primary key.  Reads try the primary key first, then
   the previous key.  A salt opened with the previous key is immediately
   re-wrapped with the primary key and written back with the remaining TTL, so
   one read pass migrates the day salt.
3. Remove `SALT_AT_REST_KEY_PREVIOUS` and deploy again.  Removing it is safe
   after the read pass because every value the process touched now carries the
   new key id.

### If both configured keys fail

If the envelope was written by a key that is neither the current nor the
previous key (for example the rotation window closed before a value was read),
the store cannot decrypt it.  It then:

1. generates a fresh random day salt;
2. writes only that salt's ciphertext with the current key and the remaining
   TTL;
3. raises `SaltStoreError`, so the collector returns `503` with
   `Retry-After: 1` **before inserting any row**.

It never falls back to plaintext and never keeps using the old salt.  The next
request reads the new ciphertext.  Only same-day visitor continuity is lost;
the previous day already used a different random salt, so there is no cross-day
linkage.

### Redis flush or missing day key

If the current day's key is absent (for example after `FLUSHDB`) the store cannot
reuse anything.  It generates a fresh random salt, writes only its ciphertext,
increments the process-local `salt_regenerated_total` counter and logs a WARN
line containing the UTC date and no IP/UA.  The request continues normally.  The
first request of a new UTC day takes the same creation path; the counter is a
diagnostic, not an error counter.  Cross-day linkage is still impossible because
the previous day's random salt is unrelated.

### Removing the key entirely

There is no derived fallback.  Without `SALT_AT_REST_KEY` the application does
not start, and `scripts/verify_offline.py` refuses to run.  This is deliberate:
a missing key must not silently produce an unprotected or predictable salt
envelope.

## Failure rules

- An unknown key id, a bad tag, a legacy envelope without a key id or a
  malformed payload is never treated as plaintext.
- Redis errors surface as `SaltStoreError` and the collector returns `503` with
  `Retry-After: 1`; no rows are written.
- The regenerated salt is stored only as ciphertext.  The plaintext exists in
  process memory for the current request and is never logged or persisted.
- The per-day salt is random and independent; losing one day does not link
  visitors across UTC days.
- A Redis dump alone does not reveal the salts and cannot reproduce visitor
  ids: each value is authenticated ciphertext tied to a key outside Redis.
- If `SALT_AT_REST_KEY` leaks, the attacker still needs a Redis dump and must
  decrypt it during the same UTC day: the salt expires at the next midnight
  (+60s), so cross-day linkage is impossible and only same-day candidate-IP
  probing against a stolen dump is in scope.  The key is injected only from the
  deployment secret store, never stored in the image, repository or logs;
  rotate it with `SALT_AT_REST_KEY_PREVIOUS` and a short dual-key window.
