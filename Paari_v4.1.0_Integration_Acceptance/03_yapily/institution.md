{
  "phase": "Yapily Modelo discovery (live sandbox)",
  "timestamp": "2026-11-27T12:53Z",
  "status": "PARTIAL",
  "institution_discovery": {
    "ok": true,
    "modelo_present": true,
    "institution_id": "modelo-sandbox",
    "name": "Modelo Sandbox",
    "environmentType": "SANDBOX",
    "credentialsType": "OPEN_BANKING_UK_AUTO",
    "country": "GB",
    "tracingId": "6b097d37cfc241d9e1c4cfcbc779bbfe"
  },
  "consent_flow": {
    "ok": false,
    "endpoint": "POST /account-auth-requests",
    "upstream_status": 403,
    "upstream_message": "You don't have the right scope to access this resource.",
    "classification": "PROVIDER-SIDE CONFIG BLOCKER: Yapily Console application lacks the account-auth/consent scope. Connector code is correct (institutions call succeeds with same credentials). Not a Paari code defect."
  },
  "accounts_transactions": "NOT TESTED — blocked upstream by consent scope.",
  "note": "Open Finance data connector only; not a payment-initiation seam. Consent is never payment authority."
}