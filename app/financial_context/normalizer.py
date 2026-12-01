"""Provider-neutral financial-context normalization; not payment authorization."""
from datetime import datetime, timezone

def normalize_accounts(payload: dict, source="mastercard_open_finance") -> dict:
    items = payload.get("accounts", []) if isinstance(payload, dict) else []
    return {"source":source,"retrieved_at":datetime.now(timezone.utc).isoformat(),"accounts":[{
        "provider_account_id":a.get("id"), "account_type":a.get("type"), "currency":a.get("currency"),
        "available_balance":(a.get("availableBalance") or {}).get("amount") if isinstance(a.get("availableBalance"),dict) else a.get("availableBalance"),
        "balance":(a.get("balance") or {}).get("amount") if isinstance(a.get("balance"),dict) else a.get("balance"),
        "institution_id":a.get("institutionId"), "status":a.get("status")
    } for a in items]}


def normalize_saltedge_accounts(payload: dict, source="salt_edge") -> dict:
    """Normalize Salt Edge v6 account objects into the provider-neutral schema.

    Salt Edge v6 account objects use different key names than the Finicity /
    Mastercard shape handled by :func:`normalize_accounts`: ``currency_code``
    (not ``currency``), ``nature`` (not ``type``), and holder/status/number
    details nested under ``extra``. This variant preserves the account
    identifier, currency, and type so the data layer does not silently drop
    available fields (spec 7.3 / 8.4). IBAN/BBAN/SWIFT/holder are fixture
    fields and are omitted or masked; the masked account number keeps the
    last four digits for verification.
    """
    items = payload.get("accounts", []) if isinstance(payload, dict) else []
    accounts = []
    for a in items:
        extra = a.get("extra") if isinstance(a.get("extra"), dict) else {}
        number = extra.get("account_number")
        accounts.append({
            "provider_account_id": a.get("id"),
            "connection_id": a.get("connection_id"),
            "name": a.get("name"),
            "account_type": a.get("nature") or a.get("type"),
            "currency": a.get("currency_code") or a.get("currency"),
            "balance": a.get("balance"),
            "available_balance": a.get("available_balance"),
            "status": extra.get("status") or a.get("status"),
            "holder_name": extra.get("holder_name"),
            "masked_account_number": str(number)[-4:] if number else None,
            "balance_updated_at": extra.get("balance_updated_at"),
            "created_at": a.get("created_at"),
        })
    return {
        "source": source,
        "retrieved_at": datetime.now(timezone.utc).isoformat(),
        "accounts": accounts,
    }


def normalize_setu_data_session(payload: dict) -> dict:
    """Return only safe, provider-neutral account summaries from Setu FI data."""
    session = payload if isinstance(payload, dict) else {}
    data = session.get("data")
    financial_information = data.get("FinancialInformation") if isinstance(data, dict) else None
    if not isinstance(financial_information, list) and isinstance(data, dict):
        nested_data = data.get("data")
        financial_information = nested_data.get("FinancialInformation") if isinstance(nested_data, dict) else None
    if not isinstance(financial_information, list):
        financial_information = session.get("FinancialInformation")
    if not isinstance(financial_information, list):
        financial_information = []

    nested_data = data.get("data") if isinstance(data, dict) and isinstance(data.get("data"), dict) else {}
    session_id = session.get("id") if isinstance(session.get("id"), str) else session.get("sessionId")
    if not isinstance(session_id, str):
        session_id = data.get("id") if isinstance(data, dict) else None
    if not isinstance(session_id, str):
        session_id = data.get("sessionId") if isinstance(data, dict) else None
    consent_id = session.get("consentId") or (data.get("consentId") if isinstance(data, dict) else None)
    accounts = []
    for fip_information in financial_information:
        if not isinstance(fip_information, dict):
            continue
        fip_id = fip_information.get("fipId")
        fip_accounts = fip_information.get("data")
        if not isinstance(fip_accounts, list):
            continue
        for account in fip_accounts:
            if not isinstance(account, dict):
                continue
            summary = account.get("Summary")
            summary = summary if isinstance(summary, dict) else {}
            transactions = account.get("Transactions")
            transactions = transactions if isinstance(transactions, dict) else {}
            transaction_items = transactions.get("Transaction")
            transaction_count = len(transaction_items) if isinstance(transaction_items, list) else None
            accounts.append({
                "masked_reference": account.get("maskedAccNumber"),
                "account_type": account.get("type") or account.get("accountType"),
                "currency": summary.get("currency") or account.get("currency"),
                "balance": summary.get("currentBalance") if "currentBalance" in summary else account.get("currentBalance"),
                "balance_timestamp": summary.get("balanceDateTime") if "balanceDateTime" in summary else account.get("balanceDateTime"),
                "transaction_window": {"from": transactions.get("startDate"), "to": transactions.get("endDate")},
                "transaction_count": transaction_count,
                "fip_id": fip_id,
                "session_id": session_id,
            })
    return {
        "source": "setu_account_aggregator",
        "session_id": session_id,
        "consent_id": consent_id,
        "accounts": accounts,
    }
