# Salt Edge Revocation Evidence (run 2)

Timestamp: 2026-11-28T15:04:15+00:00

## Consent revoked through the Paari route

- Consent: `1948999498441169229` (connection `1948999498038516040`, customer `1948210885361146099`)
- Call: `PUT /integrations/saltedge/consents/1948999498441169229/revoke?customer_id=1948210885361146099&connection_id=1948999498038516040`
- **HTTP 200** — provider returned `{"id":"1948999498441169229","connection_id":"1948999498038516040",...}`
- Code fix that made this work (2026-11-28): the live v6 API requires `customer_id` or
  `connection_id` as a query parameter on the revoke call; `app/integrations/saltedge/client.py::
  revoke_consent` now sends it, and the router 400s early if neither is supplied.
  9/9 focused tests green (`tests/test_saltedge.py`), compile clean.

## Post-revoke provider-side proof

- `GET /api/v6/consents/1948999498441169229` -> **HTTP 400** (consent no longer readable/active)
- `GET /api/v6/connections/1948999498038516040` -> **status=inactive**
- Accounts/transactions re-fetch still HTTP 200: provider retains the **last cached
  snapshot** after revocation; revocation stops *updates*, not instant reads.
  Documented, not treated as a failed revocation.

## Historical note (run 1, connection 1948976176751974571)

Run 1 proved the widget chain live (connection created, consent observed active),
but its data pull ran ~90s before the fake bank's auto-fetch finished (0 rows),
and its consent was **auto-revoked by the provider**, not by a Paari call.
Run 2 is the authoritative revocation evidence because the revoke was
initiated through the Paari route and returned HTTP 200.
