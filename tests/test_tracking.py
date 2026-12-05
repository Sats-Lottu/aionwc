import asyncio
from unittest.mock import AsyncMock

import pytest

from aionwc import (
    InvoiceExpired, NWCClient, NWCProtocolError, NWCRelayError, NWCTimeoutError, NWCWalletError,
)
from aionwc.testing import FakeWallet
from test_client import make_uri

HASH = "ab" * 32


@pytest.mark.parametrize("record", [
    {"state": "settled", "payment_hash": HASH}, {"settled_at": 123, "payment_hash": HASH},
])
async def test_already_confirmed_returns_without_waiting(monkeypatch, record):
    wallet = NWCClient(make_uri("wss://unused.example"))
    lookup = AsyncMock(return_value=record)
    monkeypatch.setattr(wallet, "lookup_invoice", lookup)
    assert await wallet.settled(HASH.upper()) == record
    lookup.assert_awaited_once_with(payment_hash=HASH)


@pytest.mark.parametrize("kwargs", [
    {"payment_hash": "invalid"}, {"payment_hash": None}, {"timeout": 0},
    {"timeout": -1}, {"timeout": float("nan")}, {"timeout": float("inf")},
    {"timeout": True}, {"poll_interval": 0}, {"poll_interval": float("inf")},
])
async def test_tracking_validates_before_lookup(kwargs):
    wallet = FakeWallet()
    with pytest.raises(ValueError):
        await wallet.settled(**{"payment_hash": HASH, **kwargs})
    assert not wallet.calls and not wallet._subscribers


async def test_notification_triggers_authoritative_lookup_and_cleans_up():
    wallet = FakeWallet()
    invoice = await wallet.make_invoice(1000)
    async with asyncio.timeout(1):
        task = asyncio.create_task(wallet.settled(invoice["payment_hash"], poll_interval=10))
        while not wallet._subscribers:
            await asyncio.sleep(0)
        # A notification for another invoice does not confirm the tracked one.
        another = await wallet.make_invoice(2000)
        wallet.settle(another["payment_hash"])
        await asyncio.sleep(0)
        assert not task.done()
        confirmation = wallet.settle(invoice["payment_hash"])
        assert await task == confirmation
    assert not wallet._subscribers
    assert await wallet.get_balance() == 3000


async def test_polling_covers_missing_notifications_and_transient_lookup_failure(monkeypatch):
    wallet = FakeWallet()
    lookup = AsyncMock(side_effect=[
        NWCRelayError("disconnected"), NWCWalletError("NOT_FOUND", "indexing"),
        {"state": "pending"}, {"state": "accepted", "settled_at": 1}, {"settled_at": True},
        {"state": "settled", "payment_hash": HASH},
    ])
    monkeypatch.setattr(wallet, "lookup_invoice", lookup)

    async def unavailable():
        raise NWCProtocolError("notifications unavailable")
        yield

    monkeypatch.setattr(wallet, "notifications", unavailable)
    async with asyncio.timeout(1):
        assert (await wallet.settled(HASH, poll_interval=0.001))["state"] == "settled"
    assert lookup.await_count == 6


@pytest.mark.parametrize("identifier", ["cd" * 32, 1, None])
async def test_tracking_rejects_a_mismatched_or_malformed_identifier(monkeypatch, identifier):
    wallet = FakeWallet()
    monkeypatch.setattr(wallet, "lookup_invoice", AsyncMock(return_value={
        "payment_hash": identifier, "state": "settled",
    }))
    with pytest.raises(NWCProtocolError, match="different payment hash"):
        await wallet.settled(HASH)


@pytest.mark.parametrize("state,expected", [("expired", InvoiceExpired), ("failed", NWCWalletError)])
async def test_tracking_reports_terminal_states(monkeypatch, state, expected):
    wallet = FakeWallet()
    monkeypatch.setattr(wallet, "lookup_invoice", AsyncMock(return_value={"state": state}))
    with pytest.raises(expected):
        await wallet.settled(HASH)


async def test_denied_lookup_fails_immediately(monkeypatch):
    wallet = FakeWallet()
    monkeypatch.setattr(wallet, "lookup_invoice", AsyncMock(side_effect=NWCWalletError("RESTRICTED", "no lookup")))
    with pytest.raises(NWCWalletError, match="RESTRICTED"):
        await wallet.settled(HASH)


async def test_local_deadline_does_not_expire_the_invoice():
    wallet = FakeWallet(timeout=0.01)
    invoice = await wallet.make_invoice(1000)
    with pytest.raises(NWCTimeoutError) as error:
        await wallet.settled(invoice["payment_hash"])
    assert error.value.request_id is None
    assert not wallet._subscribers
    assert (await wallet.lookup_invoice(payment_hash=invoice["payment_hash"]))["state"] == "pending"
    wallet.settle(invoice["payment_hash"])
    assert (await wallet.settled(invoice["payment_hash"]))["state"] == "settled"


async def test_total_deadline_includes_a_stalled_lookup(monkeypatch):
    wallet = FakeWallet()
    started, cancelled = asyncio.Event(), asyncio.Event()

    async def stalled(**kwargs):
        started.set()
        try:
            await asyncio.Event().wait()
        finally:
            cancelled.set()

    monkeypatch.setattr(wallet, "lookup_invoice", stalled)
    with pytest.raises(NWCTimeoutError):
        await wallet.settled(HASH, timeout=0.01)
    assert started.is_set() and cancelled.is_set() and not wallet._subscribers


async def test_cancellation_closes_the_notification_consumer():
    wallet = FakeWallet()
    invoice = await wallet.make_invoice(1000)
    async with asyncio.timeout(1):
        task = asyncio.create_task(wallet.settled(invoice["payment_hash"]))
        while not wallet._subscribers:
            await asyncio.sleep(0)
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
    assert not wallet._subscribers


async def test_multiple_waiters_share_no_mutable_tracking_state():
    wallet = FakeWallet()
    invoices = [await wallet.make_invoice(1000) for _ in range(2)]
    async with asyncio.timeout(1):
        tasks = [asyncio.create_task(wallet.settled(item["payment_hash"])) for item in invoices]
        while len(wallet._subscribers) != 2:
            await asyncio.sleep(0)
        for item in reversed(invoices):
            wallet.settle(item["payment_hash"])
        results = await asyncio.gather(*tasks)
    assert [item["payment_hash"] for item in results] == [item["payment_hash"] for item in invoices]
    assert not wallet._subscribers


async def test_notification_is_a_hint_until_lookup_confirms(monkeypatch):
    wallet = FakeWallet()
    lookup = AsyncMock(side_effect=[{"state": "pending"}, {"state": "pending"}, {"state": "settled"}])
    monkeypatch.setattr(wallet, "lookup_invoice", lookup)

    async def hints():
        yield {"notification_type": "payment_received", "notification": {"payment_hash": None}}
        yield {"notification_type": "payment_received", "notification": {"payment_hash": HASH}}

    monkeypatch.setattr(wallet, "notifications", hints)
    async with asyncio.timeout(1):
        assert (await wallet.settled(HASH, poll_interval=0.001))["state"] == "settled"
    assert lookup.await_count == 3


async def test_capabilities_and_budget_use_connection_permissions(monkeypatch):
    wallet = NWCClient(make_uri("wss://unused.example"))
    request = AsyncMock(return_value={"methods": ["get_budget"]})
    monkeypatch.setattr(wallet, "request", request)
    assert await wallet.get_capabilities() == {"methods": ["get_budget"], "notifications": [], "extensions": []}
    request.return_value = {"methods": [], "notifications": ["payment_sent"], "extensions": ["02", "13"]}
    assert (await wallet.get_capabilities())["notifications"] == ["payment_sent"]
    request.return_value = {}
    assert await wallet.get_budget() == {}
    request.assert_awaited_with("get_budget")


@pytest.mark.parametrize("info", [{}, {"methods": "pay_invoice"}, {"methods": [1]},
    {"methods": [" "]}, {"methods": [], "notifications": None}, {"methods": [], "extensions": [False]}])
async def test_invalid_capabilities(monkeypatch, info):
    wallet = FakeWallet()
    monkeypatch.setattr(wallet, "get_info", AsyncMock(return_value=info))
    with pytest.raises(NWCProtocolError):
        await wallet.get_capabilities()


@pytest.mark.parametrize("budget", [
    {}, {"used_budget": 0, "total_budget": 0, "renewal_period": "never"},
    {"used_budget": 100, "total_budget": 5000, "renewal_period": "monthly", "renews_at": 123},
])
async def test_budget_preserves_no_budget_and_zero_budget(budget):
    wallet = FakeWallet(budget=budget)
    assert await wallet.get_budget() == budget


@pytest.mark.parametrize("override", [
    {"used_budget": True}, {"used_budget": -1}, {"total_budget": None},
    {"total_budget": -1}, {"renewal_period": "hourly"}, {"renews_at": 123},
    {"renewal_period": "daily"}, {"renewal_period": "daily", "renews_at": True},
    {"renewal_period": "daily", "renews_at": -1},
])
async def test_invalid_budget(override):
    wallet = FakeWallet(budget={"used_budget": 0, "total_budget": 1000, "renewal_period": "never", **override})
    with pytest.raises(NWCProtocolError, match="budget"):
        await wallet.get_budget()
