# Changelog

All notable changes to `Paymos.Reqnroll` are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [1.0.1] - 2027-01-01

- fix(plugins): sync fusio contract routes, exclude lume CHANGELOG from deno fmt, gate reqnroll NuGet publish

## [1.0.0] - 2026-12-20

### Added
- **Reqnroll v2 Runtime Plugin (`PaymosReqnrollPlugin`):** Automatic plugin discovery via `Paymos.Reqnroll.ReqnrollPlugin.dll` and `[assembly: RuntimePlugin(typeof(PaymosReqnrollPlugin))]`, per-scenario isolated `IPaymosScenarioHarness` and `PaymosWebhookTestContext` registration in `IObjectContainer`, automatic step-assembly discovery, and transparent `PaymosRedactingOutputHelper` decoration for `IReqnrollOutputHelper`.
- **Built-in Gherkin Step Definitions (`PaymosStepDefinitions`):** Ready-to-use `[Given]`, `[When]`, and `[Then]` bindings for Sandbox webhook secrets, dual-secret rotation windows, deterministic Sandbox invoices (`is_test: true`), signed webhook delivery, tampered/expired/forbidden-header negative paths, `is_test`-partitioned webhook deduplication, late-payment terminal-status preservation (`paid_late_at`), invoice cancellations (`1..500` UTF-16 code units), server-calculated `full`/`overpayment` refunds, provisioning Payment Channels, Hosted Checkout URL binding, RFC 9457 Problem Details assertions, and redacted-output verification.
- **Paymos Wire Contracts & Conformance (`PaymosCatalog`, `PaymosSigner`, `PaymosWebhookVerifier`, `PaymosCheckoutUrls`, `PaymosProblemDetails`):** Full support for 4 stablecoins (`USDT`, `USDC`, `USD1`, `DAI`, 2dp) distinct from gold-backed `XAUT` (6dp), 45 fiat currencies, 13 deposit networks vs. 11 withdrawal/Payment Channel networks, exact signed `chain_id` mappings (`TON = -239`, `TON_TESTNET = -3`, `SOL = -2`, `NEAR = -15`, `SUI = -21`, plus EVM and Tron), all 9 invoice statuses and monotonic transition rules, all 18 webhook events, and all 20 official SDK conformance vectors.
- **Hardened `O(N)` Secret Redactor (`PaymosRedactor`):** Single-pass `ReadOnlySpan<char>` redactor protecting logs, LivingDoc, and TRX outputs against secret leakage, escape-sequence blinding, ANSI CSI/OSC floods, RFC 9110 auth-param whitespace bypasses, and quadratic backtracking while maintaining zero false positives on masked prefixes and standard challenge headers.
- **Multi-Targeting & CI:** Targets `net8.0` and `net9.0` with nullable reference types, XML documentation comments, `TreatWarningsAsErrors=true`, cross-platform GitHub Actions CI (`ubuntu-latest` and `windows-latest`), and NuGet release automation.
