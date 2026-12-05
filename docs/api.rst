API reference
=============

.. currentmodule:: aionwc

Client
------

Import the client and exceptions from ``aionwc``. Wallet operations are
coroutines. The constructor validates the URI and settings.

.. autoclass:: NWCClient
   :members: request, get_info, get_capabilities, get_balance, get_budget, make_invoice, pay_invoice, lookup_invoice, settled, notifications, list_transactions

Testing
-------

.. autoclass:: aionwc.testing.FakeWallet
   :members: settle, expire, advance, disconnect, interrupt_next_payment

Exceptions
----------

.. autoexception:: NWCError

.. autoexception:: NWCURIError

.. autoexception:: NWCProtocolError

.. autoexception:: NWCRelayError

.. autoexception:: NWCTimeoutError

.. autoexception:: PaymentOutcomeUnknown

.. autoexception:: InvoiceExpired

.. autoexception:: NWCWalletError
