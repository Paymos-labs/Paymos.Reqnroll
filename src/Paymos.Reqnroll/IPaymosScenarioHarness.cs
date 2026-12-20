using System.Collections.Generic;
using Reqnroll.BoDi;

namespace Paymos.Reqnroll
{
    /// <summary>
    /// Per-scenario isolated Paymos Sandbox (<c>is_test: true</c>) BDD testing harness registered in Reqnroll's
    /// scenario <see cref="IObjectContainer"/> by <see cref="PaymosReqnrollPlugin"/>.
    /// </summary>
    public interface IPaymosScenarioHarness
    {
        /// <summary>Deterministic Sandbox fixture builder scoped to this scenario.</summary>
        PaymosDeterministicFixtures Fixtures { get; }

        /// <summary>Deterministic Unix clock (seconds) for reproducible signing and replay-window tests.</summary>
        long CurrentTimestampSeconds { get; set; }

        /// <summary>Webhook replay tolerance window in seconds (default 300s).</summary>
        int WebhookToleranceSeconds { get; set; }

        /// <summary>Active primary webhook signing secret configured for the scenario.</summary>
        string? PrimaryWebhookSecret { get; }

        /// <summary>Optional rotated previous webhook signing secret during a dual-secret rotation window.</summary>
        string? PreviousWebhookSecret { get; }

        /// <summary>Active Sandbox Payment API key (<c>pk_test_*</c>).</summary>
        string SandboxPaymentApiKey { get; }

        /// <summary>Active Sandbox API signing secret (<c>sk_test_*</c>).</summary>
        string SandboxApiSecret { get; }

        /// <summary>In-memory <c>is_test</c>-partitioned webhook event deduplication store scoped to this scenario.</summary>
        PaymosWebhookDeduplicator Deduplicator { get; }

        /// <summary>Currently active tracked Sandbox invoice for the scenario.</summary>
        PaymosInvoice? CurrentInvoice { get; }

        /// <summary>All Sandbox invoices tracked by <c>invoice_id</c> in this scenario.</summary>
        IReadOnlyDictionary<string, PaymosInvoice> TrackedInvoices { get; }

        /// <summary>Most recently created Sandbox Payment Channel, if any.</summary>
        PaymosPaymentChannel? LastPaymentChannel { get; }

        /// <summary>Most recently created Sandbox refund, if any.</summary>
        PaymosRefund? LastRefund { get; }

        /// <summary>Most recently delivered signed webhook envelope, if any.</summary>
        PaymosSignedWebhookEnvelope? LastDeliveredEnvelope { get; }

        /// <summary>Most recent webhook verification result, if any.</summary>
        PaymosWebhookVerificationResult? LastVerificationResult { get; }

        /// <summary>Most recently verified and parsed webhook event, if any.</summary>
        PaymosWebhookEvent? LastVerifiedEvent { get; }

        /// <summary>Most recent RFC 9457 Problem Details generated on a rejected delivery or invalid operation.</summary>
        PaymosProblemDetails? LastProblemDetails { get; }

        /// <summary>Whether the most recently verified webhook delivery was detected as a duplicate.</summary>
        bool LastDeliveryWasDuplicate { get; }

        /// <summary>Configures a deterministic Sandbox primary webhook signing secret and registers it for redaction.</summary>
        string ConfigureSandboxWebhookSecret(string? customSecret = null);

        /// <summary>Configures a dual-secret rotation window (primary + previous secret) and registers both for redaction.</summary>
        (string PrimarySecret, string PreviousSecret) ConfigureDualSecretRotation(
            string? primarySecret = null,
            string? previousSecret = null);

        /// <summary>Registers an additional runtime secret so <see cref="PaymosRedactingOutputHelper"/> always redacts it.</summary>
        void RegisterSecretForRedaction(string? secret);

        /// <summary>Returns a snapshot of all runtime secrets registered in this scenario for redaction.</summary>
        IReadOnlyList<string> GetRegisteredSecrets();

        /// <summary>Creates and tracks a deterministic Sandbox (<c>is_test: true</c>) invoice in the given initial status.</summary>
        PaymosInvoice CreateInvoice(
            string status,
            string amount,
            string currency,
            string? network = null,
            string? paymentCurrency = null,
            bool useShortCheckoutDomain = false);

        /// <summary>Creates and tracks a deterministic Sandbox Payment Channel.</summary>
        PaymosPaymentChannel CreatePaymentChannel(
            string externalId,
            string status,
            IReadOnlyList<string> networks,
            decimal appliedFeePercent = PaymosCatalog.StandardProcessingFeePercent);

        /// <summary>Cancels the current invoice if it is in <c>awaiting_client</c>; records RFC 9457 ProblemDetails otherwise.</summary>
        bool TryCancelCurrentInvoice(string reason);

        /// <summary>Creates a server-calculated Sandbox refund for the current invoice.</summary>
        PaymosRefund CreateRefundForCurrentInvoice(PaymosRefundMode mode, string externalOrderId, string? amountOverride = null);

        /// <summary>Delivers and verifies a signed webhook event against the active scenario state.</summary>
        PaymosWebhookVerificationResult DeliverSignedWebhook(
            string eventType,
            bool signWithPreviousSecret = false,
            long? timestampOverride = null,
            string? customEventId = null,
            bool tamperSignature = false,
            bool useForbiddenLegacyHeader = false);

        /// <summary>Re-delivers the exact last signed webhook envelope to test idempotent <c>is_test</c>-partitioned deduplication.</summary>
        PaymosWebhookVerificationResult RedeliverLastWebhook();

        /// <summary>Advances the scenario deterministic clock by <paramref name="seconds"/>.</summary>
        long AdvanceClock(long seconds);
    }
}
