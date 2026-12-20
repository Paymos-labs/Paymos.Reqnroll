# Security Policy — `Paymos.Reqnroll` (`Paymos-labs/Paymos.Reqnroll`)

## Supported Versions

| Version | Supported |
|---|---|
| `1.x` | Yes |

## Reporting a Vulnerability

Please report suspected security vulnerabilities privately to **security@paymos.io**.

Include:
- Affected `Paymos.Reqnroll` version, Reqnroll version, and .NET SDK / runtime version
- Clear reproduction steps or proof-of-concept
- Potential impact and any suggested remediation

Please do not open public GitHub issues for undisclosed security vulnerabilities. For general integration help, contact **support@paymos.io** or review https://paymos.io/docs/overview.

## Security Guarantees in `Paymos.Reqnroll`

- **Sandbox-Only BDD Harness Isolation:** `PaymosScenarioContext` and `PaymosDeterministicFixtures` operate exclusively in Sandbox mode (`is_test: true`), keep webhook deduplication stores partitioned by `(is_test, event_id)`, isolate state per Reqnroll scenario container, and never open outbound network connections during test execution.
- **Route-vs-Role & Environment Isolation:** `PaymosSigner` validates API key and secret prefixes (`^(pk|rk)_(live|test)_[^\s:]+$` paired with matching `sk_(live|test)_`), rejects widget keys (`wgt_*`), refuses to sign the anonymous `GET /v1/time` endpoint, enforces `pk_*` on invoice/payment-channel/refund routes, enforces `rk_*` on balance/withdrawal routes, and enforces `*_test_*` on `/v1/sandbox/*` routes across both raw lowercase and multi-pass percent-decoded paths (up to 6 passes, rejecting `;` matrix parameters and deeper nesting).
- **Fail-Closed Hosted Checkout URL Binding:** `PaymosCheckoutUrls.ValidateHostedCheckoutUrl` permits only exact HTTPS URLs matching `https://checkout.paymos.io/invoice/{id}` or `https://pay.paymos.io/i/{id}` (`id` in `[A-Za-z0-9_-]{1,128}`), binds the path ID to the active `invoice_id`, and rejects userinfo, ports, trailing dots, query strings, fragments, percent-encoding, backslashes, dot segments, control characters, non-ASCII, lone UTF-16 surrogates, and embedded credential prefixes.
- **Constant-Time Webhook Verification:** `PaymosWebhookVerifier` accepts strictly `X-Webhook-Signature` (`t={unix},v1={64-lower-hex}[,v1=...]`), validates header names per RFC 9110 §5.6.2 while rejecting duplicate headers and non-canonical aliases, supports primary + optional rotated previous webhook secrets with replay tolerance `0..86400s`, and compares every `(secret, v1)` pair using non-short-circuiting `CryptographicOperations.FixedTimeEquals`.
- **Linear-Time `O(N)` Automatic Test Output Redaction:** `PaymosReqnrollPlugin` wraps `IReqnrollOutputHelper` with `PaymosRedactingOutputHelper` backed by `PaymosRedactor`, scrubbing registered scenario secrets, Paymos credential prefixes, HMAC signatures, and RFC 9110 auth parameters across raw text and up to 6 escape-decode passes before output reaches LivingDoc, TRX, or console logs — with resistance to ANSI CSI/OSC floods, aborted escape sequences, and quadratic backtracking.
- **RFC 9457 `ProblemDetails`:** `PaymosProblemDetails` preserves top-level `title`, `detail`, `code`, and `field` separately from per-field validation entries, emits `application/problem+json; charset=utf-8`, `X-Content-Type-Options: nosniff`, and `Cache-Control: no-store`, and never leaks raw credentials or unredacted secrets in exceptions or assertions.
