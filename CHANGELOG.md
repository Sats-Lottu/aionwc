# Changelog

## [0.3.1] - 2026-12-17

### Security

- Limit FastAPI payment request bodies to 1 MiB by default. Oversized
  requests return HTTP 413 before payment processing. Set `max_body_bytes`
  on `require_payment` for endpoints that need a different limit.

## [0.3.0] - 2026-12-05

### Added

- Await checkout invoice confirmation with `wallet.settled(payment_hash,
  timeout=120)`, combining authenticated notifications with invoice lookups
  and recovery from transient relay failures within a total local deadline.
- Consume NWC-02 payment notifications through `wallet.notifications()` with
  encryption negotiation, automatic reconnection, and bounded deduplication.
- Query connection spending limits and renewal schedules with `get_budget()`
  (NWC-13), and inspect authorized methods, notification types, and extensions
  with `get_capabilities()`.
- Test application payment flows with `aionwc.testing.FakeWallet`, including
  deterministic settlement, expiration, disconnects, and uncertain outcomes.
- Handle wallet-confirmed invoice expiration with `InvoiceExpired`.

### Changed

- Raise `PaymentOutcomeUnknown` when a published payment has no conclusive
  response, exposing the invoice, request ID, and decoded payment hash for
  recovery. It inherits from `NWCRelayError`; payment response timeouts retain
  `NWCTimeoutError` as their cause. Explicit rejections keep their normal errors.

## [0.2.0] - 2026-11-17

### Added

- Pay for HTTP resources with L402/LSAT, MPP Lightning charge, and x402 v2
  Lightning using an NWC wallet and a caller-owned HTTP client.
- Charge for FastAPI endpoints with invoice issuance, request binding,
  verified preimages, receipts, and replay protection.
- Configure protocol detection priority and restrict accepted protocols.
  The default is L402, MPP, then x402, with an L402 JSON body fallback.
- Supply application-owned challenge storage through the asynchronous
  `PaymentStore` interface. The guide includes a SQLAlchemy implementation.
- Decode and verify BOLT11 invoices with the adapted internal implementation
  and existing secp256k1 arithmetic.
- Install HTTP support through the `payments` and `fastapi` extras.

### Fixed

- Return HTTP 400 for malformed FastAPI query strings and request targets
  before attempting invoice issuance or verification.

### Documentation and validation

- Refresh the README with the project logo, badges, and payment examples.
- Cover all executable library lines with 294 tests that run without Docker.
- Verify the NWC invoice lifecycle and all three HTTP protocols in four
  Docker integration tests using LNbits and a Nostr relay with test funds.
- Require coverage and Docker integration checks before PyPI publication.

[0.2.0]: https://github.com/Sats-Lottu/aionwc/compare/v0.1.1...v0.2.0
[0.3.0]: https://github.com/Sats-Lottu/aionwc/compare/v0.2.0...v0.3.0
[0.3.1]: https://github.com/Sats-Lottu/aionwc/compare/v0.3.0...v0.3.1
