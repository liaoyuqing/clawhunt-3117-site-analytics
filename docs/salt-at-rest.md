# Salt-at-rest key and rotation

The daily visitor salt is runtime data: 32 random bytes generated once per UTC
day and kept in Redis under `visitor:salt:<YYYY-MM-DD>`.  It is never an
environment variable and never a fallback secret.  The value stored in Redis is
an AES-256-GCM envelope:

```text
v1:<key-id>:base64(nonce || AES-256-GCM(plaintext salt, key))
```

`key-id` is `db:<sha256(key)[:8]>` for the default key and
`env:<sha256(key)[:8]>` for an override.  The id is not secret and only selects
the key; it is not part of the AAD, so a changed id simply selects a different
key and normally fails tag verification.

## Default: no new secret

The default wrapping key is derived from the already required `DATABASE_URL`:

```text
HKDF-SHA256(
    ikm  = DATABASE_URL as UTF-8,
    salt = b"site-analytics/salt-at-rest",
    info = b"v1",
    length = 32,
)
```

There is no `SALT_AT_REST_KEY` requirement and no startup failure when it is
empty.  A Redis dump alone cannot reveal the salt without the database
credential and the HKDF constants.  Rotating the database credential rotates the
wrapping key because the derived key changes.

## Optional override

`SALT_AT_REST_KEY` (64 hex characters or urlsafe base64, exactly 32 bytes) can
be set to keep the Redis key material separate from the database credential.
When present it is the primary key.  `SALT_AT_REST_KEY_PREVIOUS` is read-only and
exists only for the rotation window.  Both are optional; a malformed configured
override fails closed with a `SaltStoreError`/503 rather than silently falling
back.

## Rotation contract

### Default mode: rotate `DATABASE_URL`

1. New envelopes are written with a new `db:<hash>` key id.
2. An existing envelope with the old key id cannot be decrypted; the store
   discards it, generates a fresh day salt, writes only the new ciphertext and
   raises `SaltStoreError`.
3. The collector returns `503` before inserting any row.  No plaintext is
   written, no old salt is used, and no fallback to plaintext exists.
4. The next request reads the new ciphertext and continues.  Only same-day
   visitor continuity is lost; the previous day is already a different random
   salt, so there is no cross-day linkage.

### Override mode: new key plus previous key

1. Set the new `SALT_AT_REST_KEY` and put the old value in
   `SALT_AT_REST_KEY_PREVIOUS`.  Restart/deploy once.
2. Reads try the primary `env:<hash>` key first, then the previous key.  A salt
   opened with the previous key is immediately re-wrapped with the primary key
   and written back with the remaining TTL.  One read pass migrates the day salt.
3. After the pass, remove `SALT_AT_REST_KEY_PREVIOUS`.
4. If both overrides are removed, the derived `db:<hash>` key is primary; an old
   `env:<hash>` envelope is unknown and follows the fail-closed path above.

## Failure rules

- An unknown key id, a bad tag, a legacy envelope without a key id or a
  malformed payload is never treated as plaintext.
- Redis errors surface as `SaltStoreError` and the collector returns `503` with
  `Retry-After: 1`; no rows are written.
- The regenerated salt is stored only as ciphertext.  The plaintext exists in
  process memory for the current request and is never logged or persisted.
- The per-day salt is random and independent; losing one day does not link
  visitors across UTC days.
