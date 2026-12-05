"""Errors raised by the Nostr Wallet Connect client."""


class NWCError(Exception):
    """Base class for NWC client errors."""


class NWCURIError(NWCError, ValueError):
    """The wallet connection URI is invalid."""


class NWCProtocolError(NWCError):
    """The wallet returned invalid protocol data or the client cannot use a protocol mode."""


class NWCRelayError(NWCError):
    """A relay could not deliver the request or its response.

    :ivar request_id: Signed event ID if the client attempted to publish the request.
    :ivar rejected: Whether the relay explicitly rejected publication.
    """

    def __init__(
        self, message: str, *, request_id: str | None = None, rejected: bool = False
    ) -> None:
        self.request_id = request_id
        self.rejected = rejected
        super().__init__(message)


class NWCTimeoutError(NWCRelayError, TimeoutError):
    """The request deadline passed before the wallet responded."""


class PaymentOutcomeUnknown(NWCRelayError):
    """A payment was submitted without a conclusive wallet response.

    Query ``lookup_invoice(invoice=error.invoice)`` before considering a retry.
    The exception message does not include the invoice or connection credentials.

    :ivar request_id: Signed request event ID.
    :ivar invoice: BOLT11 invoice for a subsequent lookup.
    :ivar payment_hash: Payment hash when the invoice could be decoded, otherwise None.
    """

    def __init__(
        self, *, request_id: str, invoice: str, payment_hash: str | None = None
    ) -> None:
        self.invoice = invoice
        self.payment_hash = payment_hash
        super().__init__(
            "Payment outcome is unknown; look up the invoice before retrying",
            request_id=request_id,
        )


class InvoiceExpired(NWCError):
    """The wallet reports that the tracked invoice has expired.

    :ivar payment_hash: Identifier of the expired invoice.
    """

    def __init__(self, payment_hash: str) -> None:
        self.payment_hash = payment_hash
        super().__init__("The invoice expired before settlement")


class NWCWalletError(NWCError):
    """The wallet returned a NIP-47 error.

    :ivar code: Protocol error code supplied by the wallet.
    :ivar message: Human-readable wallet error message.
    """

    def __init__(self, code: str, message: str) -> None:
        self.code = code
        self.message = message
        super().__init__(f"{code}: {message}")
