import asyncio
from contextlib import aclosing

import pytest

from aionwc import InvoiceExpired, NWCRelayError, NWCWalletError, PaymentOutcomeUnknown
from aionwc.testing import FakeWallet


@pytest.mark.parametrize("options", [
    {"balance_msat": -1}, {"balance_msat": True}, {"now": -1}, {"now": True}, {"timeout": 0},
])
def test_fake_configuration(options):
    with pytest.raises(ValueError):
        FakeWallet(**options)


async def test_receiving_is_deterministic_and_isolated():
    first, second = FakeWallet(), FakeWallet()
    invoice = await first.make_invoice(21000, description="order", expiry=30)
    assert invoice == await second.make_invoice(21000, description="order", expiry=30)
    invoice["state"] = "mutated"
    assert (await first.lookup_invoice(payment_hash=invoice["payment_hash"]))["state"] == "pending"
    settled = first.settle(invoice["payment_hash"])
    assert first.settle(invoice["payment_hash"]) == settled
    assert await first.get_balance() == 21000 and await second.get_balance() == 0
    first.expire(invoice["payment_hash"])
    assert await first.settled(invoice["payment_hash"]) == settled
    settled["state"] = "mutated"
    assert (await first.lookup_invoice(invoice=invoice["invoice"]))["state"] == "settled"


async def test_expiration_uses_the_simulated_clock():
    wallet = FakeWallet()
    invoice = await wallet.make_invoice(1000, expiry=30)
    wallet.advance(29)
    assert (await wallet.lookup_invoice(invoice=invoice["invoice"]))["state"] == "pending"
    wallet.advance(1)
    with pytest.raises(InvoiceExpired) as error:
        await wallet.settled(invoice["payment_hash"])
    assert error.value.payment_hash == invoice["payment_hash"]
    with pytest.raises(InvoiceExpired):
        wallet.settle(invoice["payment_hash"])
    assert await wallet.get_balance() == 0


@pytest.mark.parametrize("seconds", [-1, True, 1.5])
def test_fake_clock_rejects_invalid_advances(seconds):
    with pytest.raises(ValueError):
        FakeWallet().advance(seconds)


@pytest.mark.parametrize("settle", [False, True])
async def test_payment_response_loss_is_recoverable_without_repaying(settle):
    recipient = FakeWallet()
    sender = FakeWallet(balance_msat=10000)
    invoice = await recipient.make_invoice(1000)
    sender.interrupt_next_payment(settle=settle)
    with pytest.raises(PaymentOutcomeUnknown) as error:
        await sender.pay_invoice(invoice["invoice"])
    assert error.value.invoice == invoice["invoice"]
    assert error.value.payment_hash == invoice["payment_hash"]
    assert len(error.value.request_id) == 64
    status = await sender.lookup_invoice(invoice=error.value.invoice)
    assert status["state"] == ("settled" if settle else "pending")
    if not settle:
        sender.settle(invoice["payment_hash"])
    confirmation = await sender.settled(invoice["payment_hash"])
    assert confirmation["state"] == "settled"
    assert await sender.get_balance() == 9000
    assert len([call for call in sender.calls if call[0] == "pay_invoice"]) == 1


async def test_sending_emits_a_single_event_and_spends_budget_once():
    budget = {"total_budget": 5000, "used_budget": 0, "renewal_period": "never"}
    sender = FakeWallet(balance_msat=10000, budget=budget)
    invoice = await FakeWallet().make_invoice(1000)
    async with asyncio.timeout(1), aclosing(sender.notifications()) as stream:
        event_task = asyncio.create_task(anext(stream))
        await asyncio.sleep(0)
        payment = await sender.pay_invoice(invoice["invoice"])
        event = await event_task
    assert event["notification_type"] == "payment_sent"
    assert event["notification"]["preimage"] == payment["preimage"]
    assert await sender.pay_invoice(invoice["invoice"]) == payment
    assert await sender.get_balance() == 9000
    assert (await sender.get_budget())["used_budget"] == 1000 and budget["used_budget"] == 0
    assert not sender._subscribers


async def test_disconnect_before_publication_does_not_spend():
    sender = FakeWallet(balance_msat=10000)
    invoice = await FakeWallet().make_invoice(1000)
    sender.disconnect()
    with pytest.raises(NWCRelayError) as error:
        await sender.pay_invoice(invoice["invoice"])
    assert error.value.request_id is None
    assert await sender.get_balance() == 10000
    assert await sender.list_transactions() == []
    assert (await sender.get_capabilities())["extensions"] == ["02", "13"]


async def test_fake_reports_permissions_missing_invoice_and_unknown_method():
    wallet = FakeWallet(methods=("get_info", "lookup_invoice", "unknown"))
    assert (await wallet.get_capabilities())["methods"] == ["get_info", "lookup_invoice", "unknown"]
    with pytest.raises(NWCWalletError, match="RESTRICTED"):
        await wallet.get_balance()
    with pytest.raises(NWCWalletError, match="NOT_FOUND"):
        await wallet.lookup_invoice(payment_hash="ab" * 32)
    with pytest.raises(NWCWalletError, match="NOT_IMPLEMENTED"):
        await wallet.request("unknown")
    with pytest.raises(ValueError):
        await wallet.request(" ")


@pytest.mark.parametrize("invoice", ["invalid", "lnfake:0:1:invalid", "lnfake:x:1:invalid", None])
async def test_fake_rejects_non_simulated_invoices(invoice):
    wallet = FakeWallet(balance_msat=10000)
    with pytest.raises(NWCWalletError, match="lnfake"):
        await wallet.pay_invoice(invoice)


async def test_fake_rejects_self_payments_insufficient_funds_and_exhausted_budget():
    issuer = FakeWallet(balance_msat=10000)
    invoice = await issuer.make_invoice(1000)
    with pytest.raises(NWCWalletError, match="own"):
        await issuer.pay_invoice(invoice["invoice"])
    with pytest.raises(NWCWalletError, match="INSUFFICIENT_BALANCE"):
        await FakeWallet().pay_invoice(invoice["invoice"])
    budget = {"total_budget": 0, "used_budget": 0, "renewal_period": "never"}
    with pytest.raises(NWCWalletError, match="QUOTA_EXCEEDED"):
        await FakeWallet(balance_msat=10000, budget=budget).pay_invoice(invoice["invoice"])


async def test_fake_transaction_filters_and_pagination():
    wallet = FakeWallet()
    first = await wallet.make_invoice(1000)
    wallet.settle(first["payment_hash"])
    wallet.advance(10)
    second = await wallet.make_invoice(2000)
    assert [item["amount"] for item in await wallet.list_transactions()] == [2000, 1000]
    assert [item["amount"] for item in await wallet.list_transactions(unpaid=False)] == [1000]
    assert await wallet.list_transactions(transaction_type="outgoing") == []
    assert len(await wallet.list_transactions(from_timestamp=second["created_at"])) == 1
    assert len(await wallet.list_transactions(until_timestamp=first["created_at"])) == 1
    assert [item["amount"] for item in await wallet.list_transactions(offset=1, limit=1)] == [1000]


async def test_pending_payments_cannot_settle_beyond_the_available_balance():
    recipient, sender = FakeWallet(), FakeWallet(balance_msat=1500)
    invoices = [await recipient.make_invoice(1000) for _ in range(2)]
    for invoice in invoices:
        sender.interrupt_next_payment(settle=False)
        with pytest.raises(PaymentOutcomeUnknown):
            await sender.pay_invoice(invoice["invoice"])
    sender.settle(invoices[0]["payment_hash"])
    with pytest.raises(NWCWalletError, match="INSUFFICIENT_BALANCE"):
        sender.settle(invoices[1]["payment_hash"])
    assert await sender.get_balance() == 500
