Wallet operations
=================

Wallets can limit a connection to specific methods. Use
:meth:`aionwc.NWCClient.get_info` to inspect the methods reported by your
wallet and grant the connection the permissions your application needs.

Create and look up an invoice
-----------------------------

Pass the amount in millisatoshis. This example creates a 21-satoshi BOLT11
invoice and reads back its status by payment hash.

.. code-block:: python

   from aionwc import NWCClient


   async def create_example_invoice(wallet: NWCClient):
       invoice = await wallet.make_invoice(
           21_000,
           description="Example invoice",
           expiry=300,
       )
       status = await wallet.lookup_invoice(payment_hash=invoice["payment_hash"])
       return invoice["invoice"], status

The result fields depend on the wallet. You can also look up an invoice
using ``lookup_invoice(invoice=bolt11)``.

Track a checkout invoice
------------------------

Use ``settled`` to return the invoice once the wallet confirms payment:

.. code-block:: python

   invoice = await wallet.make_invoice(21_000, description="Order 123")
   confirmation = await wallet.settled(invoice["payment_hash"], timeout=120)
   # Persist confirmation and update the order in your application.

``settled`` performs an initial lookup, listens for notifications, and waits
up to ``poll_interval`` seconds (default: 2) between queries. Notifications
shorten that wait. Periodic lookups cover disconnects, missing events,
and wallets without notification support. The connection needs permission to
call ``lookup_invoice``. A notification alone does not complete the operation.

``timeout`` is a total local deadline including network requests. If omitted,
it defaults to the client's timeout. :exc:`aionwc.NWCTimeoutError` means this
deadline passed; it does not cancel or expire the invoice. Persist its hash
and call ``lookup_invoice`` or ``settled`` later. Cancellation also leaves the
invoice intact and closes the tracking task and its notification connection.

:exc:`aionwc.InvoiceExpired` means the wallet explicitly reported expiration.
A failed outgoing payment raises :exc:`aionwc.NWCWalletError` with code
``PAYMENT_FAILED``. Other wallet errors, such as denied lookup permissions,
propagate immediately. Transient relay errors are retried within the deadline.

Consume wallet notifications
----------------------------

.. code-block:: python

   from contextlib import aclosing

   async with aclosing(wallet.notifications()) as events:
       async for event in events:
           kind = event["notification_type"]
           transaction = event["notification"]
           if kind in {"payment_received", "payment_sent"}:
               await process_payment(kind, transaction)

Each iterator opens one connection and returns the original NWC-02 envelope.
The client verifies the wallet's signature, recipient, and encrypted payload,
negotiates NIP-44 or legacy NIP-04, reconnects with bounded backoff, and
suppresses the most recent 1,024 duplicate event IDs. A relay that explicitly
closes the subscription raises :exc:`aionwc.NWCRelayError`.

Notification delivery is best effort. Relays may discard events while the
application is offline. For a service forwarding events to a message broker,
persist processed payment identifiers and reconcile ``list_transactions``
after interruptions. Use ``settled`` for confirmation of a specific invoice.

Connection capabilities and budget
----------------------------------

.. code-block:: python

   capabilities = await wallet.get_capabilities()
   if "get_budget" in capabilities["methods"]:
       budget = await wallet.get_budget()
       if budget:
           remaining_msat = max(0, budget["total_budget"] - budget["used_budget"])
           next_reset = budget.get("renews_at")

``get_capabilities`` reads the connection's authorized ``methods``,
``notifications``, and ``extensions`` from ``get_info`` on each call. Missing
optional lists become empty lists. It does not cache permission decisions.

``get_budget`` implements NWC-13. Values are in millisatoshis; the result
includes ``used_budget``, ``total_budget``, ``renewal_period``, and, for a
renewing budget, ``renews_at``. An empty result means no configured budget.
An explicit ``total_budget=0`` is a configured zero allowance. Budget access
is independent of ``get_balance`` permissions, and an allowance does not
guarantee sufficient wallet funds. Unsupported or denied methods raise the
wallet's ``NOT_IMPLEMENTED`` or ``RESTRICTED`` error.

Pay an invoice
--------------

Call ``await wallet.pay_invoice(bolt11)`` to ask the wallet to pay a BOLT11
invoice. Pass ``amount_msat`` when the invoice leaves the amount unspecified.
On success, the method returns the wallet's result dictionary.

If a payment was published and the relay disconnects, times out, or provides
an invalid response, :exc:`aionwc.PaymentOutcomeUnknown` exposes ``request_id``,
``invoice``, and ``payment_hash`` when decoding the invoice succeeded. Its
cause retains the original transport or protocol error. Query the operation
before deciding whether to pay again:

.. code-block:: python

   from aionwc import PaymentOutcomeUnknown

   try:
       result = await wallet.pay_invoice(bolt11)
   except PaymentOutcomeUnknown as error:
       status = await wallet.lookup_invoice(invoice=error.invoice)
       # Reconcile status with application state before any new payment attempt.

``PaymentOutcomeUnknown`` inherits from ``NWCRelayError``. Existing handlers
for that base class still apply. A payment response timeout now raises
``PaymentOutcomeUnknown`` with an ``NWCTimeoutError`` cause. Failures before
publication retain their normal relay or timeout exceptions. Explicit relay
rejections and wallet errors remain conclusive errors. Payments are never
automatically republished after an attempted send.

Deterministic application tests
-------------------------------

.. code-block:: python

   import asyncio
   from aionwc.testing import FakeWallet

   wallet = FakeWallet()
   invoice = await wallet.make_invoice(21_000, expiry=300)
   tracking = asyncio.create_task(wallet.settled(invoice["payment_hash"]))
   wallet.settle(invoice["payment_hash"])
   confirmation = await tracking
   assert confirmation["state"] == "settled"

``FakeWallet`` implements the same async helpers without a URI, relay,
Docker, or real funds. ``settle(hash)`` confirms a payment once and emits its
notification. ``expire(hash)`` and ``advance(seconds)`` deterministically
expire unpaid invoices. The simulated clock starts at a fixed Unix timestamp;
asyncio still controls local tracking deadlines. Fake invoices use ``lnfake:``
identifiers and cannot be used as BOLT11 invoices or HTTP payment challenges.

For an outgoing payment, create its invoice on another ``FakeWallet`` and
use a payer with ``balance_msat``. Call ``payer.interrupt_next_payment()``
before paying to simulate successful submission followed by a lost response.
It raises ``PaymentOutcomeUnknown`` and a lookup reports settlement. With
``settle=False``, lookup reports pending until ``payer.settle(hash)``. This
does not settle the separate recipient instance automatically.
``disconnect()`` fails the next request before publication. The public
``calls`` list records command names and copied parameters for assertions.

Protocol references: `NWC-02 notifications
<https://github.com/nostr-wallet-connect/nwc/blob/main/02.md>`_ and
`NWC-13 budgets <https://github.com/nostr-wallet-connect/nwc/blob/main/13.md>`_.

List transactions
-----------------

Use ``transaction_type="incoming"`` or ``transaction_type="outgoing"``
to filter by direction. For example, inside an async function, call
``await wallet.list_transactions(transaction_type="incoming", limit=10)``.
The method also accepts an offset, Unix timestamp bounds in seconds, and an
``unpaid`` filter. The wallet determines which optional filters it supports.

Handle errors
-------------

Use :exc:`aionwc.NWCWalletError` to read a rejection from the wallet.
Its ``code`` and ``message`` attributes contain the NIP-47 error.
See :doc:`api` for the other public exceptions.
