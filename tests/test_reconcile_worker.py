"""Task D1: reconciliation worker with retry and dead-letter."""
from datetime import datetime, timezone

from tests.conftest import _migrate_fresh
from app.reconcile_worker import ReconciliationWorker
from app import models


def test_worker_dead_letters_after_max_attempts(paari_client):
    ctx = paari_client
    session = ctx.Session()
    # The bounded_authorization must have a real intent behind it: the Phase 6
    # multi-tenancy migration adds a real FK (intent_id -> payment_intents) on
    # Postgres, and SQLite only passes this test because FK enforcement is OFF
    # by default there. Creating the intent makes the fixture valid on both.
    intent = models.PaymentIntent(
        intent_id="reconcile-worker-intent",
        agent_id=ctx.agent_id,
        org_id="default",
        transaction_id="TXN-reconcile-worker",
        idempotency_key="idem-reconcile-worker",
        merchant="TestMerchant",
        amount_minor_units=1000,
        currency="INR",
        action="make_payment",
        decision=models.GovernanceDecision.ALLOW,
        reasons=["test fixture"],
    )
    session.add(intent)
    session.flush()
    auth = models.BoundedAuthorization(
        authorization_id="reconcile-worker-auth",
        intent_id="reconcile-worker-intent",
        agent_id=ctx.agent_id,
        org_id="default",
        transaction_id="TXN-reconcile-worker",
        merchant="TestMerchant",
        amount_minor_units=1000,
        currency="INR",
        token="token",
        expires_at=datetime.now(timezone.utc),
    )
    session.add(auth)
    txn = models.ProviderTransaction(
        authorization_id="reconcile-worker-auth",
        intent_id="reconcile-worker-intent",
        agent_id=ctx.agent_id,
        org_id="default",
        state="PROVIDER_UNKNOWN",
        attempts=0,
    )
    session.add(txn)
    session.commit()

    worker = ReconciliationWorker(interval_seconds=1, dead_letter_after=2)

    class FakeReconcile:
        def reconcile(self, authorization_id):
            return {"found": False, "order": None}

    import app.reconcile as reconcile_mod
    original = reconcile_mod.reconcile_one
    reconcile_mod.reconcile_one = lambda db, aid: {"status": "unreconciled", "state": "PROVIDER_UNKNOWN"}

    try:
        worker._run_batch(session)
        session.refresh(txn)
        assert txn.attempts == 1
        assert txn.reconciliation_attempts == 1
        # The retry is scheduled with backoff; move the timestamp into the past
        # to test the second delivery without sleeping in the unit test.
        txn.next_reconcile_at = datetime(2000, 1, 1, tzinfo=timezone.utc)
        session.commit()
        worker._run_batch(session)
        session.refresh(txn)
        assert txn.attempts >= 2
        assert txn.reconciliation_attempts >= 2
        assert txn.state == "PROVIDER_UNKNOWN"
        assert txn.dead_lettered_at is not None
        assert txn.next_reconcile_at is None
        assert "dead-letter" in (txn.last_error or "")
    finally:
        reconcile_mod.reconcile_one = original
        session.close()


def test_worker_starts_without_an_explicit_url(tmp_path, monkeypatch):
    """The production path calls `start()` with no argument.

    That is precisely how the shipped worker died: app.main does
    `ReconciliationWorker(...).start()`, the old `start()` mapped a missing
    `db_url` to `engine=None`, no session factory was built, and every batch
    raised AttributeError while the log cheerfully reported the worker as
    started. Existing tests injected a session or passed a URL, so the only
    code path production takes was the one nobody exercised.
    """
    from app.reconcile_worker import ReconciliationWorker

    url = f"sqlite:///{(tmp_path / 'worker_default.db').as_posix()}"
    _migrate_fresh(url)
    monkeypatch.setattr("app.reconcile_worker.get_engine", lambda u=None: __import__(
        "sqlalchemy").create_engine(u or url))

    worker = ReconciliationWorker(interval_seconds=1)
    monkeypatch.setattr("app.database.DATABASE_URL", url)
    calls = []
    monkeypatch.setattr(worker, "_run_batch", lambda session: calls.append(session))
    worker.start()
    try:
        import time
        for _ in range(30):
            if calls:
                break
            time.sleep(0.1)
    finally:
        worker.stop()

    assert calls, "worker started via the production path but never ran a batch"
    assert calls[0] is not None, "worker ran a batch with a None session"


def test_worker_does_not_reconcile_authorization_before_provider_submission(paari_client, monkeypatch):
    ctx = paari_client
    session = ctx.Session()
    intent = models.PaymentIntent(
        intent_id="reconcile-worker-authorized-intent", agent_id=ctx.agent_id, org_id="default",
        transaction_id="TXN-reconcile-worker-authorized", idempotency_key="idem-reconcile-worker-authorized",
        merchant="TestMerchant", amount_minor_units=1000, currency="INR", action="make_payment",
        decision=models.GovernanceDecision.ALLOW, reasons=["test fixture"],
    )
    session.add(intent)
    session.flush()
    auth = models.BoundedAuthorization(
        authorization_id="reconcile-worker-authorized-auth", intent_id=intent.intent_id,
        agent_id=ctx.agent_id, org_id="default", transaction_id=intent.transaction_id,
        merchant="TestMerchant", amount_minor_units=1000, currency="INR", token="token",
        expires_at=datetime.now(timezone.utc),
    )
    session.add(auth)
    txn = models.ProviderTransaction(
        authorization_id=auth.authorization_id, intent_id=intent.intent_id,
        agent_id=ctx.agent_id, org_id="default", state="AUTHORIZED", attempts=0,
    )
    session.add(txn)
    session.commit()

    import app.reconcile as reconcile_mod
    calls = []
    original = reconcile_mod.reconcile_one
    reconcile_mod.reconcile_one = lambda db, aid: calls.append(aid) or {"status": "unreconciled"}
    try:
        ReconciliationWorker(interval_seconds=1)._run_batch(session)
        session.refresh(txn)
        assert calls == []
        assert txn.reconciliation_attempts == 0
        assert txn.next_reconcile_at is None
    finally:
        reconcile_mod.reconcile_one = original
        session.close()


def _make_txn(ctx, session, *, auth_id, intent_id, txn_id, state):
    intent = models.PaymentIntent(
        intent_id=intent_id, agent_id=ctx.agent_id, org_id="default",
        transaction_id=txn_id, idempotency_key=f"idem-{txn_id}", merchant="TestMerchant",
        amount_minor_units=1000, currency="INR", action="make_payment",
        decision=models.GovernanceDecision.ALLOW, reasons=["fixture"],
    )
    session.add(intent); session.flush()
    auth = models.BoundedAuthorization(
        authorization_id=auth_id, intent_id=intent_id, agent_id=ctx.agent_id,
        org_id="default", transaction_id=txn_id, merchant="TestMerchant",
        amount_minor_units=1000, currency="INR", token="token",
        expires_at=datetime.now(timezone.utc),
    )
    session.add(auth)
    txn = models.ProviderTransaction(
        authorization_id=auth_id, intent_id=intent_id, agent_id=ctx.agent_id,
        org_id="default", state=state, attempts=0,
    )
    session.add(txn); session.commit()
    return txn


def test_pending_buyer_never_dead_letters_on_attempt_count(paari_client):
    """Phase 3 A1: a PROVIDER_SUBMITTED (awaiting-buyer) order must keep being
    retried on the escalating backoff and NOT die on attempt count, even when the
    worker runs many more batches than dead_letter_after."""
    from app.reconcile_worker import ReconciliationWorker
    import app.reconcile as reconcile_mod

    ctx = paari_client
    session = ctx.Session()
    txn = _make_txn(ctx, session, auth_id="pend-a1-auth", intent_id="pend-a1-intent",
                    txn_id="TXN-pend-a1", state="PROVIDER_SUBMITTED")
    original = reconcile_mod.reconcile_one
    reconcile_mod.reconcile_one = lambda db, aid: {"status": "unreconciled", "state": "PROVIDER_SUBMITTED"}
    try:
        worker = ReconciliationWorker(interval_seconds=1, dead_letter_after=2)
        for _ in range(5):  # far more than dead_letter_after
            worker._run_batch(session)
            session.refresh(txn)
            assert txn.dead_lettered_at is None, "a pending buyer must not be killed on attempt count"
            assert txn.state == "PROVIDER_SUBMITTED"
            assert txn.next_reconcile_at is not None, "a pending buyer must stay scheduled for retry"
            txn.next_reconcile_at = datetime(2000, 1, 1, tzinfo=timezone.utc)
            session.commit()
        session.refresh(txn)
        assert txn.attempts >= 5
        assert txn.dead_lettered_at is None
    finally:
        reconcile_mod.reconcile_one = original
        session.close()


def test_pending_buyer_dead_letters_only_after_wallclock_timeout(paari_client):
    """Phase 3 A1 (timeout path): a still-pending order IS parked for manual
    review once it has sat unreconciled beyond pending_timeout_minutes."""
    from app.reconcile_worker import ReconciliationWorker
    import app.reconcile as reconcile_mod
    from datetime import timedelta

    ctx = paari_client
    session = ctx.Session()
    txn = _make_txn(ctx, session, auth_id="pend-t-auth", intent_id="pend-t-intent",
                    txn_id="TXN-pend-t", state="PROVIDER_SUBMITTED")
    txn.created_at = datetime.now(timezone.utc) - timedelta(minutes=45)
    session.commit()
    original = reconcile_mod.reconcile_one
    reconcile_mod.reconcile_one = lambda db, aid: {"status": "unreconciled", "state": "PROVIDER_SUBMITTED"}
    try:
        worker = ReconciliationWorker(interval_seconds=1, dead_letter_after=2,
                                      pending_timeout_minutes=30)
        worker._run_batch(session)
        session.refresh(txn)
        assert txn.dead_lettered_at is not None, "an elapsed pending timeout must park the row"
        assert "pending" in (txn.last_error or ""), f"timeout reason must say pending, got: {txn.last_error}"
        assert txn.state == "PROVIDER_SUBMITTED"
    finally:
        reconcile_mod.reconcile_one = original
        session.close()


def test_webhook_reverses_a_dead_letter(paari_client):
    """Phase 3 A2/A3: a verified webhook for a dead-lettered row re-arms it -
    the dead-letter flag is cleared and a `recovered_by_webhook` audit event is
    written, so reconciliation resumes by design."""
    from app.routers.payments import _note_webhook_recovery

    ctx = paari_client
    session = ctx.Session()
    txn = _make_txn(ctx, session, auth_id="recov-auth", intent_id="recov-intent",
                    txn_id="TXN-recov", state="PROVIDER_SUBMITTED")
    txn.dead_lettered_at = datetime.now(timezone.utc)
    txn.next_reconcile_at = None
    session.commit()

    _note_webhook_recovery(session, txn, event_id="WH-TEST", event_type="payment.approved",
                           provider_name="paypal")
    session.refresh(txn)
    assert txn.dead_lettered_at is None, "a webhook recovery must clear the dead-letter flag"
    assert txn.next_reconcile_at is None, "recovery must re-arm the worker, not schedule a backoff"

    recovered = session.query(models.AuditEvent).filter_by(
        transaction_id="TXN-recov", kind="recovered_by_webhook").all()
    assert recovered, "a recovered_by_webhook audit event must be recorded"
    detail = recovered[-1].detail
    assert detail.get("event_id") == "WH-TEST"
    assert detail.get("from_state") == "PROVIDER_SUBMITTED"
    session.close()
