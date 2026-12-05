"""Deterministic, in-memory wallet for application tests; never uses real funds."""

import asyncio
from collections.abc import AsyncGenerator, Mapping
from copy import deepcopy
from hashlib import sha256
from typing import Any

from ._protocol import JsonObject
from ._tracking import positive_seconds
from .client import NWCClient
from .errors import InvoiceExpired, NWCRelayError, NWCWalletError, PaymentOutcomeUnknown

_METHODS = (
    "get_info", "get_balance", "get_budget", "make_invoice", "pay_invoice",
    "lookup_invoice", "list_transactions",
)


def _preimage(counter: int) -> str:
    return sha256(f"aionwc.testing:{counter}".encode()).hexdigest()


class FakeWallet(NWCClient):
    """Exercise the public wallet API without a URI, network, or dependencies.

    ``make_invoice`` issues deterministic ``lnfake:`` identifiers usable only
    with FakeWallet. They are not BOLT11 invoices and cannot pay HTTP challenges.
    ``settle`` simulates payment confirmation, ``expire`` simulates expiration,
    and ``advance`` moves the wallet's clock without sleeping. Async settlement
    deadlines still use asyncio's clock. Each instance has isolated state.

    :param balance_msat: Initial simulated balance in millisatoshis.
    :param timeout: Default total deadline for ``settled``.
    :param budget: Optional NWC-13 budget object; copied on construction.
    :param now: Initial simulated Unix timestamp.
    :param methods: Methods authorized for this simulated connection.
    """

    def __init__(
        self, *, balance_msat: int = 0, timeout: float = 30.0,
        budget: JsonObject | None = None, now: int = 1_700_000_000,
        methods: tuple[str, ...] = _METHODS,
    ) -> None:
        positive_seconds(timeout, "timeout")
        if type(balance_msat) is not int or balance_msat < 0:
            raise ValueError("balance_msat must be a non-negative integer")
        if type(now) is not int or now < 0:
            raise ValueError("now must be a non-negative Unix timestamp")
        self._timeout = timeout
        self._balance = balance_msat
        self._budget = deepcopy(budget) if budget is not None else {}
        self._now = now
        self._methods = tuple(methods)
        self._invoices: dict[str, JsonObject] = {}
        self._preimages: dict[str, str] = {}
        self._subscribers: set[asyncio.Queue[JsonObject]] = set()
        self._counter = 0
        self._requests = 0
        self._disconnect = False
        self._interrupted_payment: bool | None = None
        self.calls: list[tuple[str, JsonObject]] = []

    def disconnect(self) -> None:
        """Make the next request fail before publication, without changing funds."""
        self._disconnect = True

    def interrupt_next_payment(self, *, settle: bool = True) -> None:
        """Lose the next payment response after submission.

        With ``settle=True`` the payment succeeds before the connection drops.
        Otherwise it stays pending until ``settle(payment_hash)`` is called.
        Both cases raise ``PaymentOutcomeUnknown`` with a recoverable reference.
        """
        self._interrupted_payment = settle

    def _emit(self, transaction: JsonObject) -> None:
        event = {
            "notification_type": "payment_received" if transaction["type"] == "incoming" else "payment_sent",
            "notification": transaction,
        }
        for queue in self._subscribers:
            queue.put_nowait(deepcopy(event))

    def settle(self, payment_hash: str) -> JsonObject:
        """Confirm a known invoice, update funds once, and emit its notification."""
        transaction = self._find({"payment_hash": payment_hash})
        if transaction["state"] == "expired":
            raise InvoiceExpired(payment_hash)
        if transaction["state"] != "settled":
            amount = transaction["amount"]
            if transaction["type"] == "outgoing":
                if amount > self._balance:
                    raise NWCWalletError("INSUFFICIENT_BALANCE", "Insufficient simulated funds")
                self._balance -= amount
                if self._budget:
                    self._budget["used_budget"] += amount
            else:
                self._balance += amount
            transaction.update(
                state="settled", settled_at=self._now,
                preimage=self._preimages[payment_hash],
            )
            self._emit(transaction)
        return deepcopy(transaction)

    def expire(self, payment_hash: str) -> None:
        """Mark a pending invoice as expired; settled invoices stay confirmed."""
        transaction = self._find({"payment_hash": payment_hash})
        if transaction["state"] != "settled":
            transaction["state"] = "expired"

    def advance(self, seconds: int) -> None:
        """Advance simulated time and expire unpaid incoming invoices."""
        if type(seconds) is not int or seconds < 0:
            raise ValueError("seconds must be a non-negative integer")
        self._now += seconds
        for transaction in self._invoices.values():
            if (transaction["type"] == "incoming" and transaction["state"] == "pending"
                    and transaction["expires_at"] <= self._now):
                self.expire(transaction["payment_hash"])

    def _find(self, params: JsonObject) -> JsonObject:
        identifier = params.get("payment_hash")
        if identifier is None:
            identifier = next((key for key, item in self._invoices.items()
                               if item["invoice"] == params.get("invoice")), None)
        if identifier not in self._invoices:
            raise NWCWalletError("NOT_FOUND", "Simulated invoice not found")
        return self._invoices[identifier]

    async def notifications(self) -> AsyncGenerator[JsonObject, None]:
        """Yield simulated NWC-02 envelopes; cancellation removes the subscriber."""
        queue: asyncio.Queue[JsonObject] = asyncio.Queue()
        self._subscribers.add(queue)
        try:
            while True:
                yield await queue.get()
        finally:
            self._subscribers.remove(queue)

    async def request(
        self, method: str, params: Mapping[str, Any] | None = None
    ) -> JsonObject:
        """Dispatch a simulated command; prefer the inherited public helpers."""
        if not isinstance(method, str) or not method.strip():
            raise ValueError("method must be a non-empty string")
        arguments = {} if params is None else dict(params)
        self.calls.append((method, deepcopy(arguments)))
        if self._disconnect:
            self._disconnect = False
            raise NWCRelayError("Simulated disconnect before publication")
        if method not in self._methods:
            raise NWCWalletError("RESTRICTED", "Method not authorized for this connection")
        if method == "get_info":
            return {"alias": "FakeWallet", "methods": list(self._methods),
                    "notifications": ["payment_received", "payment_sent"], "extensions": ["02", "13"]}
        if method == "get_balance":
            return {"balance": self._balance}
        if method == "get_budget":
            return deepcopy(self._budget)
        if method == "make_invoice":
            self._counter += 1
            preimage = _preimage(self._counter)
            payment_hash = sha256(bytes.fromhex(preimage)).hexdigest()
            amount = arguments["amount"]
            transaction = {
                **arguments, "type": "incoming", "state": "pending",
                "payment_hash": payment_hash,
                "invoice": f"lnfake:{amount}:{self._counter}:{payment_hash}",
                "created_at": self._now, "expires_at": self._now + arguments.get("expiry", 3600),
                "fees_paid": 0,
            }
            self._invoices[payment_hash] = transaction
            self._preimages[payment_hash] = preimage
            return deepcopy(transaction)
        if method == "lookup_invoice":
            return deepcopy(self._find(arguments))
        if method == "pay_invoice":
            return self._pay(arguments["invoice"])
        if method == "list_transactions":
            items = [item for item in self._invoices.values()
                     if (arguments.get("type", item["type"]) == item["type"]
                         and arguments.get("from", 0) <= item["created_at"]
                         and item["created_at"] <= arguments.get("until", self._now)
                         and (arguments.get("unpaid", True) or item["state"] == "settled"))]
            items.sort(key=lambda item: item["created_at"], reverse=True)
            offset = arguments.get("offset", 0)
            return {"transactions": deepcopy(items[offset:offset + arguments.get("limit", len(items))])}
        raise NWCWalletError("NOT_IMPLEMENTED", "Unknown simulated method")

    def _pay(self, invoice: str) -> JsonObject:
        try:
            prefix, amount_text, counter_text, payment_hash = invoice.split(":")
            amount, counter = int(amount_text), int(counter_text)
            preimage = _preimage(counter)
            if (prefix != "lnfake" or amount <= 0 or counter <= 0
                    or sha256(bytes.fromhex(preimage)).hexdigest() != payment_hash):
                raise ValueError
        except (ValueError, AttributeError):
            raise NWCWalletError("OTHER", "FakeWallet requires an lnfake invoice") from None
        if payment_hash in self._invoices:
            transaction = self._invoices[payment_hash]
            if transaction["type"] != "outgoing":
                raise NWCWalletError("OTHER", "Cannot pay your own simulated invoice")
        else:
            if amount > self._balance:
                raise NWCWalletError("INSUFFICIENT_BALANCE", "Insufficient simulated funds")
            if self._budget and amount + self._budget["used_budget"] > self._budget["total_budget"]:
                raise NWCWalletError("QUOTA_EXCEEDED", "Simulated connection budget exceeded")
            transaction = {
                "type": "outgoing", "state": "pending", "invoice": invoice,
                "payment_hash": payment_hash, "amount": amount,
                "created_at": self._now, "fees_paid": 0,
            }
            self._invoices[payment_hash] = transaction
            self._preimages[payment_hash] = preimage
        self._requests += 1
        interruption, self._interrupted_payment = self._interrupted_payment, None
        if interruption is not False:
            self.settle(payment_hash)
        if interruption is not None:
            raise PaymentOutcomeUnknown(
                request_id=sha256(f"request:{self._requests}".encode()).hexdigest(),
                invoice=invoice, payment_hash=payment_hash,
            )
        return {"preimage": transaction["preimage"], "fees_paid": 0}
