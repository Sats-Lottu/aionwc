"""Payment tracking shared by the relay client and the deterministic test wallet."""

import asyncio
import math
import re
from collections.abc import AsyncGenerator
from typing import Any, Protocol

from .errors import (
    InvoiceExpired, NWCError, NWCProtocolError, NWCRelayError, NWCTimeoutError, NWCWalletError,
)


class TrackedWallet(Protocol):
    async def lookup_invoice(self, *, payment_hash: str) -> dict[str, Any]: ...

    def notifications(self) -> AsyncGenerator[dict[str, Any], None]: ...


def positive_seconds(value: float, name: str) -> None:
    if isinstance(value, bool) or not math.isfinite(value) or value <= 0:
        raise ValueError(f"{name} must be finite and positive")


async def settled(
    wallet: TrackedWallet, payment_hash: str, *, timeout: float, poll_interval: float
) -> dict[str, Any]:
    if not isinstance(payment_hash, str) or re.fullmatch(r"[0-9a-fA-F]{64}", payment_hash) is None:
        raise ValueError("payment_hash must be a 32-byte hexadecimal string")
    positive_seconds(timeout, "timeout")
    positive_seconds(poll_interval, "poll_interval")
    payment_hash = payment_hash.lower()
    changed = asyncio.Event()

    async def listen() -> None:
        stream = wallet.notifications()
        try:
            async for event in stream:
                identifier = event["notification"].get("payment_hash")
                if isinstance(identifier, str) and identifier.lower() == payment_hash:
                    changed.set()
        except NWCError:
            # Notifications are optional; lookup remains authoritative.
            pass
        finally:
            await stream.aclose()

    listener = asyncio.create_task(listen())
    try:
        async with asyncio.timeout(timeout):
            while True:
                changed.clear()
                try:
                    invoice = await wallet.lookup_invoice(payment_hash=payment_hash)
                except NWCRelayError:
                    invoice = {}
                except NWCWalletError as error:
                    if error.code != "NOT_FOUND":
                        raise
                    invoice = {}
                identifier = invoice.get("payment_hash", payment_hash)
                if not isinstance(identifier, str) or identifier.lower() != payment_hash:
                    raise NWCProtocolError("Wallet returned a different payment hash")
                if invoice.get("state") == "settled" or (
                    invoice.get("state") is None
                    and type(invoice.get("settled_at")) is int and invoice["settled_at"] > 0
                ):
                    return invoice
                if invoice.get("state") == "expired":
                    raise InvoiceExpired(payment_hash)
                if invoice.get("state") == "failed":
                    raise NWCWalletError("PAYMENT_FAILED", "The tracked payment failed")
                try:
                    await asyncio.wait_for(changed.wait(), timeout=poll_interval)
                except TimeoutError:
                    pass
    except TimeoutError:
        raise NWCTimeoutError("Timed out waiting for invoice settlement") from None
    finally:
        listener.cancel()
        await asyncio.gather(listener, return_exceptions=True)
