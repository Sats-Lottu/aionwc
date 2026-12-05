import asyncio
import json
from contextlib import aclosing

import pytest
from websockets.asyncio.server import serve

from aionwc import NWCClient, NWCRelayError, PaymentOutcomeUnknown
from aionwc._encryption import nip04_encrypt, nip44_encrypt
from test_client import (
    CLIENT_PUBKEY, SHARED_KEY, WALLET_KEY, WALLET_PUBKEY, make_event, make_uri, relay_uri,
)


def notification(encryption, payment_hash="ab" * 32, **kwargs):
    payload = kwargs.pop("payload", {"notification_type": "payment_received", "notification": {"payment_hash": payment_hash}})
    encrypt = nip44_encrypt if encryption == "nip44_v2" else nip04_encrypt
    kind = 23197 if encryption == "nip44_v2" else 23196
    return make_event(kwargs.pop("secret", WALLET_KEY), kind,
                      encrypt(SHARED_KEY, json.dumps(payload)), kwargs.pop("tags", [["p", CLIENT_PUBKEY]]))


@pytest.mark.parametrize("encryption", ["nip04", "nip44_v2"])
async def test_notifications_validate_signature_recipient_payload_and_kind(encryption):
    async def handler(socket):
        _, discovery, _ = json.loads(await socket.recv())
        info = make_event(WALLET_KEY, 13194, "get_info", [["encryption", encryption]])
        await socket.send(json.dumps(["EVENT", discovery, info]))
        assert json.loads(await socket.recv()) == ["CLOSE", discovery]
        _, subscription, filters = json.loads(await socket.recv())
        assert filters["authors"] == [WALLET_PUBKEY] and filters["#p"] == [CLIENT_PUBKEY]
        assert filters["kinds"] == [23197 if encryption == "nip44_v2" else 23196]
        assert isinstance(filters["since"], int)
        valid = notification(encryption)
        invalid = [
            notification(encryption, secret=7), notification(encryption, tags=[]),
            {**valid, "sig": "0" * 128}, {**valid, "kind": 23195},
            notification(encryption, payload={"notification_type": "payment_received", "notification": []}),
            make_event(WALLET_KEY, valid["kind"], "invalid ciphertext", [["p", CLIENT_PUBKEY]]),
        ]
        await socket.send(json.dumps(["EOSE", subscription]))
        await socket.send(json.dumps(["EVENT", "wrong-subscription", valid]))
        for event in invalid + [valid, valid]:
            await socket.send(json.dumps(["EVENT", subscription, event]))
        sent = notification(encryption, payload={"notification_type": "payment_sent", "notification": {"payment_hash": "cd" * 32}})
        await socket.send(json.dumps(["EVENT", subscription, sent]))
        await socket.wait_closed()

    async with serve(handler, "127.0.0.1", 0) as server:
        wallet = NWCClient(make_uri(relay_uri(server)), timeout=1)
        async with asyncio.timeout(2), aclosing(wallet.notifications()) as stream:
            assert (await anext(stream))["notification_type"] == "payment_received"
            assert (await anext(stream))["notification_type"] == "payment_sent"


async def test_reconnects_and_deduplicates_replayed_events():
    calls = []
    first, second = notification("nip44_v2"), notification("nip44_v2", "cd" * 32)

    async def handler(socket):
        _, subscription, filters = json.loads(await socket.recv())
        calls.append(filters)
        await socket.send(json.dumps(["EVENT", subscription, first]))
        if len(calls) == 1:
            await socket.close()
        else:
            await socket.send(json.dumps(["EVENT", subscription, second]))
            await socket.wait_closed()

    async with serve(handler, "127.0.0.1", 0) as server:
        wallet = NWCClient(make_uri(relay_uri(server)), encryption="nip44_v2")
        async with asyncio.timeout(2), aclosing(wallet.notifications()) as stream:
            assert (await anext(stream))["notification"]["payment_hash"] == "ab" * 32
            assert (await anext(stream))["notification"]["payment_hash"] == "cd" * 32
    assert len(calls) == 2 and calls[1]["since"] >= calls[0]["since"]


async def test_notification_relay_fallback():
    async def handler(socket):
        _, subscription, _ = json.loads(await socket.recv())
        await socket.send(json.dumps(["EVENT", subscription, notification("nip04")]))
        await socket.wait_closed()

    async with serve(handler, "127.0.0.1", 0) as closed:
        unavailable = relay_uri(closed)
    async with serve(handler, "127.0.0.1", 0) as server:
        wallet = NWCClient(make_uri(unavailable, relay_uri(server)), timeout=0.1, encryption="nip04")
        async with asyncio.timeout(5), aclosing(wallet.notifications()) as stream:
            assert (await anext(stream))["notification_type"] == "payment_received"


async def test_explicit_notification_subscription_rejection_is_reported():
    async def handler(socket):
        _, subscription, _ = json.loads(await socket.recv())
        await socket.send(json.dumps(["CLOSED", subscription, "restricted"]))

    async with serve(handler, "127.0.0.1", 0) as server:
        wallet = NWCClient(make_uri(relay_uri(server)), encryption="nip44_v2")
        async with aclosing(wallet.notifications()) as stream:
            with pytest.raises(NWCRelayError, match="notification subscription"):
                await anext(stream)


@pytest.mark.parametrize("reason", ["disconnect", "closed", "invalid-result", "rejected"])
async def test_payment_unknown_only_after_publication_without_conclusive_response(reason, invoice_factory):
    invoice = invoice_factory("lnbc10n", [("p", b"a" * 32), ("s", b"b" * 32), ("d", "test")])

    async def handler(socket):
        _, subscription, _ = json.loads(await socket.recv())
        _, request = json.loads(await socket.recv())
        if reason == "disconnect":
            await socket.close()
        elif reason == "closed":
            await socket.send(json.dumps(["CLOSED", subscription]))
        elif reason == "rejected":
            await socket.send(json.dumps(["OK", request["id"], False, "blocked"]))
        else:
            event = make_event(WALLET_KEY, 23195, nip44_encrypt(SHARED_KEY, "{}"),
                               [["p", CLIENT_PUBKEY], ["e", request["id"]]])
            await socket.send(json.dumps(["EVENT", subscription, event]))
        await socket.wait_closed()

    async with serve(handler, "127.0.0.1", 0) as server:
        wallet = NWCClient(make_uri(relay_uri(server)), encryption="nip44_v2")
        with pytest.raises(NWCRelayError) as error:
            await wallet.pay_invoice(invoice)
        if reason == "rejected":
            assert not isinstance(error.value, PaymentOutcomeUnknown) and error.value.rejected
        else:
            assert isinstance(error.value, PaymentOutcomeUnknown)
            assert error.value.payment_hash == (b"a" * 32).hex()
            assert error.value.invoice == invoice
            assert invoice not in str(error.value) and invoice not in repr(error.value)
            assert error.value.request_id is not None


async def test_notification_deduplication_memory_is_bounded(monkeypatch):
    import aionwc.client as implementation

    # Signature and encryption behavior is exercised above with real events.
    # This stream isolates eviction without signing thousands of fixtures.
    monkeypatch.setattr(implementation, "signed_event", lambda event, **kwargs: event)
    monkeypatch.setattr(implementation, "notification_payload", lambda connection, event, encryption: {"index": event["id"]})

    async def handler(socket):
        _, subscription, _ = json.loads(await socket.recv())
        for index in [*range(1025), 0]:
            await socket.send(json.dumps(["EVENT", subscription, {
                "id": str(index), "created_at": 0, "tags": [["p", CLIENT_PUBKEY]],
            }]))
        await socket.wait_closed()

    async with serve(handler, "127.0.0.1", 0) as server:
        wallet = NWCClient(make_uri(relay_uri(server)), encryption="nip44_v2")
        async with asyncio.timeout(5), aclosing(wallet.notifications()) as stream:
            results = [await anext(stream) for _ in range(1026)]
    assert results[0] == results[-1] == {"index": "0"}
