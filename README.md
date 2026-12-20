# Paymos.Reqnroll

[![CI](https://github.com/Paymos-labs/Paymos.Reqnroll/actions/workflows/ci.yml/badge.svg)](https://github.com/Paymos-labs/Paymos.Reqnroll/actions/workflows/ci.yml)
[![NuGet](https://img.shields.io/nuget/v/Paymos.Reqnroll.svg)](https://www.nuget.org/packages/Paymos.Reqnroll)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

Official **Reqnroll v2** BDD runtime plugin for **[Paymos](https://paymos.io/)** — a custodial crypto payment gateway for accepting **4 stablecoins (`USDT`, `USDC`, `USD1`, `DAI`) and gold-backed `XAUT`** across **13 deposit networks** and **45 fiat pricing currencies**, with zero Paymos withdrawal commission (senders pay blockchain gas only) and zero Paymos refund commission (blockchain gas only).

`Paymos.Reqnroll` ships as an auto-discovered `.NET 8` / `.NET 9` Reqnroll runtime plugin (`Paymos.Reqnroll.ReqnrollPlugin.dll`) that wires per-scenario isolated Sandbox test harnesses, ready-to-use Gherkin `[Binding]` step definitions, canonical HMAC-SHA256 webhook verification, monotonic 9-state invoice lifecycle tracking, RFC 9457 Problem Details assertions, and automatic linear-time `O(N)` secret redaction across `IReqnrollOutputHelper` so credentials never leak into LivingDoc or TRX reports.

Documentation: [Paymos Testing Guide](https://paymos.io/docs/testing) · [Webhook Verification](https://paymos.io/docs/webhooks/verify) · [Supported Currencies & Networks](https://paymos.io/docs/supported-currencies) · [Error Codes](https://paymos.io/docs/errors/codes)

---

## Features

- **Automatic Reqnroll v2 Runtime Plugin Discovery:** Installs `[assembly: RuntimePlugin(typeof(PaymosReqnrollPlugin))]`, registers `IPaymosScenarioHarness` and `PaymosWebhookTestContext` per scenario in Reqnroll's `IObjectContainer`, registers `PaymosStepDefinitions` automatically without `reqnroll.json` boilerplate, and wraps `IReqnrollOutputHelper` with `PaymosRedactingOutputHelper`.
- **Strictly Sandbox-Only Deterministic Fixtures:** Every generated invoice, Payment Channel, refund, and webhook carries `is_test: true` with deterministic seeded identifiers, amounts, deposit addresses, and checkout URLs so CI runs stay 100% reproducible without external network calls.
- **Canonical HMAC-SHA256 Webhook Signing & Verification:** Signs and verifies `X-Webhook-Signature` (`t={unix},v1={64-lower-hex}`) using non-short-circuiting `CryptographicOperations.FixedTimeEquals`, dual-secret rotation windows (primary + previous secret), configurable replay tolerance (`0..86400s`, default `300s`), `is_test`-partitioned event deduplication, and strict rejection of non-canonical legacy headers.
- **Real `Paymos.MerchantApi` Wire Contracts:**
  - **Assets:** 4 stablecoins (`USDT`, `USDC`, `USD1`, `DAI`, 2 decimal places) kept strictly distinct from gold-backed `XAUT` (6 decimal places), plus all 45 fiat pricing currencies (`USD`, `EUR`, `GBP`, `JPY`, `KWD`, `BRL`, and more).
  - **Networks & Signed `chain_id`:** 13 deposit networks vs. 11 withdrawal / Payment Channel networks (`NEAR` and `SUI` are deposit-only), including signed negative non-EVM chain IDs (`TON = -239`, `TON_TESTNET = -3`, `SOL = -2`, `NEAR = -15`, `SUI = -21`).
  - **9-State Monotonic Invoice Lifecycle:** `awaiting_client`, `awaiting_payment`, `confirming`, `underpaid_waiting`, `paid`, `paid_over`, `underpaid`, `expired`, `cancelled` — including late payments (`invoice.paid_late`) that preserve terminal `status` (`expired` / `underpaid` / `cancelled`) and `completed_at` while setting `paid_late_at` monotonically.
  - **Strict Hosted Checkout URL Binding:** Allows only `https://checkout.paymos.io/invoice/{id}` and `https://pay.paymos.io/i/{id}` strictly bound to the active `invoice_id`.
  - **Provisioning Payment Channels & Server-Calculated Refunds:** Supports `{project_id, external_id}` Payment Channel creation (omitting `address` and token `minimum_deposit` while `"provisioning"`, numeric `applied_fee_percent` such as `0.5` or `1.0`) and `full` / `overpayment` refunds with `1..200`-char `external_order_id` (no `wgt_` prefix ban) and up to 18 decimal places.
- **RFC 9457 Problem Details & Hardened `O(N)` Redactor:** Structured `application/problem+json` error assertions (`status`, `code`, `field`, `errors`) plus a single-pass `ReadOnlySpan<char>` secret redactor immune to escape-sequence blinding, ANSI CSI/OSC floods, RFC 9110 auth-param whitespace tricks, and catastrophic regex backtracking.

---

## Installation

Add `Paymos.Reqnroll` to your Reqnroll test project alongside your Reqnroll test-runner adapter (such as `Reqnroll.xUnit`, `Reqnroll.NUnit`, or `Reqnroll.MsTest`):

```bash
dotnet add package Paymos.Reqnroll
```

Supported frameworks: **.NET 8.0** and **.NET 9.0** with **Reqnroll 2.x**.

No extra `reqnroll.json` configuration is required — Reqnroll discovers `Paymos.Reqnroll.ReqnrollPlugin.dll` automatically at test startup.

---

## Quick Start (Gherkin Feature)

Drop a `.feature` file into your Reqnroll test project and use the built-in Paymos steps immediately:

```gherkin
Feature: Paymos Checkout and Webhook Processing
  Verify deterministic Paymos Sandbox invoices, signed webhooks,
  dual-secret rotation, and fail-closed replay protection.

  Scenario: Standard USDT invoice settles on TRC20 with bound checkout URL
    Given a Paymos sandbox webhook secret
    And a Paymos invoice in status "awaiting_payment" for "49.50" "USDT" on "TRC20"
    When Paymos delivers a signed "invoice.confirming" webhook
    Then the webhook verification should succeed
    And the invoice state should be "confirming"
    When Paymos delivers a signed "invoice.paid" webhook
    Then the webhook verification should succeed
    And the invoice state should be "paid"
    And the invoice payment chain id should be 728126428
    And the Paymos checkout URL should match the invoice
    And the redacted output should not contain any active secrets

  Scenario: Late payment on an expired invoice preserves terminal status
    Given a Paymos sandbox webhook secret
    And a Paymos invoice in status "expired" for "100.00" "USDC" on "BASE"
    When Paymos delivers a signed "invoice.paid_late" webhook
    Then the webhook verification should succeed
    And the invoice should preserve terminal status "expired" with paid_late_at set

  Scenario: Dual-secret rotation accepts previous secret and rejects tampered digests
    Given a Paymos dual-secret rotation window
    And a Paymos invoice in status "awaiting_payment" for "25.00" "USDC" on "SOL"
    When Paymos delivers a signed "invoice.paid" webhook signed with the previous secret
    Then the webhook verification should succeed
    And the invoice state should be "paid"
    And the invoice payment chain id should be -2
    When Paymos delivers a tampered webhook signature
    Then the webhook verification should fail with RFC 9457 status 401 and code "invalid_signature"
```

---

## Built-In Step Definitions

| Step | Behavior |
|---|---|
| `Given a Paymos sandbox webhook secret` | Generates a deterministic Sandbox primary webhook secret and registers it for automatic redaction. |
| `Given a Paymos dual-secret rotation window` | Configures deterministic primary + previous webhook signing secrets. |
| `Given a Paymos invoice in status "<status>" for "<amount>" "<currency>"` | Creates a Sandbox invoice (`is_test: true`) without locking network (required for fiat pricing orders). |
| `Given a Paymos invoice in status "<status>" for "<amount>" "<currency>" on "<network>"` | Creates a Sandbox invoice locked to one of the 13 deposit networks (including signed `chain_id`). |
| `Given a Paymos invoice in status "<status>" for "<amount>" "<currency>" on "<network>" using short checkout URL` | Creates a Sandbox invoice with a `https://pay.paymos.io/i/{id}` checkout URL. |
| `Given a Paymos payment channel for customer "<id>" in status "<status>" on "<networks>"` | Creates a Sandbox Payment Channel (`provisioning` / `active` / `blocked`). |
| `When Paymos delivers a signed "<event>" webhook` | Signs and verifies a canonical `X-Webhook-Signature` webhook for the active invoice. |
| `When Paymos delivers a signed "<event>" webhook signed with the previous secret` | Tests zero-downtime secret rotation using the previous webhook secret. |
| `When Paymos delivers the same signed webhook again` | Re-delivers the exact last envelope to assert `is_test`-partitioned idempotency. |
| `When Paymos delivers a tampered webhook signature` | Flips the HMAC digest to verify fail-closed `401 invalid_signature`. |
| `When Paymos delivers an expired webhook timestamp` | Sends a timestamp older than the 300-second replay window (`401 timestamp_expired`). |
| `When the merchant cancels the invoice with reason "<reason>"` | Cancels an `awaiting_client` invoice (`1..500` UTF-16 code units) or records `409 invoice_cannot_be_cancelled`. |
| `When the merchant requests a "<mode>" refund with external order id "<id>"` | Creates a server-calculated `full` or `overpayment` refund (`1..200` chars). |
| `Then the webhook verification should succeed` | Asserts valid HMAC-SHA256 signature and timestamp window. |
| `Then the webhook verification should fail with RFC 9457 status <status> and code "<code>"` | Asserts exact RFC 9457 HTTP status and canonical error code. |
| `Then the invoice state should be "<status>"` | Asserts wire status, `is_final`, and `completed_at`. |
| `Then the invoice should preserve terminal status "<status>" with paid_late_at set` | Asserts late-payment terminal-state preservation and positive `paid_late_at`. |
| `Then the Paymos checkout URL should match the invoice` | Verifies allowlisted Paymos host and exact `invoice_id` binding. |
| `Then the redacted output should not contain any active secrets` | Proves `PaymosRedactingOutputHelper` scrubbed every scenario secret. |

---

## Programmatic Usage via Dependency Injection

Inject `IPaymosScenarioHarness`, `PaymosWebhookTestContext`, and `IReqnrollOutputHelper` into your own `[Binding]` classes to extend or assert directly against your application's webhook endpoint:

```csharp
using Paymos.Reqnroll;
using Reqnroll;

[Binding]
public sealed class CheckoutSteps
{
    private readonly IPaymosScenarioHarness _paymos;
    private readonly PaymosWebhookTestContext _webhooks;
    private readonly IReqnrollOutputHelper _output;

    public CheckoutSteps(
        IPaymosScenarioHarness paymos,
        PaymosWebhookTestContext webhooks,
        IReqnrollOutputHelper output)
    {
        _paymos = paymos;
        _webhooks = webhooks;
        _output = output;
    }

    [When(@"my app receives the signed Paymos webhook")]
    public void WhenMyAppReceivesSignedWebhook()
    {
        _webhooks.DeliverSigned("invoice.paid");
        _webhooks.AssertVerified();
        _output.WriteLine($"Verified event {_webhooks.LastEnvelope?.EventId} on invoice {_paymos.CurrentInvoice?.InvoiceId}");
    }
}
```

You can also use the standalone primitives directly in unit or integration tests:
- `PaymosWebhookVerifier.Verify(...)` — constant-time HMAC-SHA256 verification with dual-secret rotation and RFC 9110 header checks.
- `PaymosSigner.SignRequest(...)` — canonical Paymos HMAC-SHA256 request signing (`Authorization` with `HMAC-SHA256` scheme and `X-Request-Timestamp`).
- `PaymosCatalog` — authoritative assets, 45 fiat currencies, 13 deposit vs. 11 withdrawal networks, signed `chain_id` table, 18 webhook events, and 9-state invoice transition rules.
- `PaymosProblemDetails` — RFC 9457 `application/problem+json` parser and serializer.
- `PaymosRedactor` — single-pass `O(N)` `ReadOnlySpan<char>` secret redactor for logs and test reports.

---

## Building and Testing

```bash
dotnet restore Paymos.Reqnroll.sln
dotnet build Paymos.Reqnroll.sln -c Release --no-restore
dotnet test Paymos.Reqnroll.sln -c Release --no-build
dotnet pack src/Paymos.Reqnroll/Paymos.Reqnroll.csproj -c Release --no-build -o ./artifacts
```

---

## Security & Links

- Security policy and vulnerability disclosure: see [SECURITY.md](SECURITY.md) or email **security@paymos.io**.
- Support and integration questions: **support@paymos.io** · [Paymos Documentation](https://paymos.io/docs/overview) · [Pricing](https://paymos.io/pricing).
- License: [MIT](LICENSE).
