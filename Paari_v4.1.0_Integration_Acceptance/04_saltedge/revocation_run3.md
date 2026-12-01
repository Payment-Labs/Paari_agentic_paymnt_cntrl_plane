# Salt Edge Consent Revocation — run 3 (fresh customer, 2026-11-30)

## Revocation proof (Paari route, provider-confirmed)

- **Consent ID:** `1950216492314270010`
- **Revoke call:** `PUT /integrations/saltedge/consents/{id}/revoke?customer_id=1950215965501299431` (Paari admin route)
- **HTTP status:** 200
- **Provider confirmation:** response body shows the consent `status: revoked`
  (connection `1950216491869673777`, customer `1950215965501299431`)
- **Post-revoke accounts re-fetch:** HTTP 200 — provider still serves the
  last cached snapshot after revocation (provider semantics: revocation stops
  *updates*, not instant reads). Documented, not treated as a failed revoke.
- **Post-revoke consent status (provider direct):** None — the consent is
  no longer readable as active (provider 400 on the revoked id).

## Chain proven this run

```
customer 1950215965501299431 (fresh, Paari route)
  -> connect session (HTTP 200, from_date floor now 2024-11-10)
  -> browser: Fake Bank Simple login (pre-seeded fake-bank credentials)
  -> connection 1950216491869673777  (inactive -> active in ~10s)
  -> consent 1950216492314270010  ACTIVE at fetch time (scopes accounts+transactions)
  -> accounts: HTTP 200, 5 accounts (normalized: provider_account_id present)
  -> transactions: HTTP 200, 17 transactions (sanitized, no IBAN/BBAN/SWIFT)
  -> revoke via Paari route: HTTP 200, provider status=revoked
```

## 409 negative case (documented)

A second widget run against customer `1948210885361146099` returned **409
Conflict: "You have already used these credentials to connect with this
provider"** — Salt Edge's fake bank refuses to re-bind the same pre-seeded
credentials to a customer that already used them. This is the expected
provider behavior (credential-reuse guard), not a Paari defect; the fix was a
fresh customer, which succeeded on the first attempt.

## Honest boundaries

- Data access under consent only — Open Finance consent is NOT payment authority.
- Post-revoke cached reads are provider semantics, documented above.
- `from_date` floor moved 2024-11-08 -> 2024-11-10 on 2026-11-30; client +
  router defaults updated (tests/test_saltedge.py 9/9, compile clean).
