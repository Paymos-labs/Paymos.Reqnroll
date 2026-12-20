using System;

namespace Paymos.Reqnroll
{
    /// <summary>
    /// Focused BDD webhook test context registered in Reqnroll's scenario container alongside
    /// <see cref="IPaymosScenarioHarness"/> for ergonomic step-definition injection.
    /// </summary>
    public sealed class PaymosWebhookTestContext
    {
        private readonly IPaymosScenarioHarness _harness;

        /// <summary>Initializes a new <see cref="PaymosWebhookTestContext"/> backed by <paramref name="harness"/>.</summary>
        public PaymosWebhookTestContext(IPaymosScenarioHarness harness)
        {
            _harness = harness ?? throw new ArgumentNullException(nameof(harness));
        }

        /// <summary>Most recently delivered signed webhook envelope.</summary>
        public PaymosSignedWebhookEnvelope? LastEnvelope => _harness.LastDeliveredEnvelope;

        /// <summary>Most recent verification outcome.</summary>
        public PaymosWebhookVerificationResult? LastResult => _harness.LastVerificationResult;

        /// <summary>Most recently verified Paymos webhook event.</summary>
        public PaymosWebhookEvent? LastEvent => _harness.LastVerifiedEvent;

        /// <summary>Most recent RFC 9457 Problem Details produced by a rejected webhook delivery.</summary>
        public PaymosProblemDetails? LastProblem => _harness.LastProblemDetails;

        /// <summary>Whether the last verified delivery was flagged as a duplicate in the <c>is_test</c>-partitioned store.</summary>
        public bool WasDuplicate => _harness.LastDeliveryWasDuplicate;

        /// <summary>Delivers a signed webhook event using the active primary secret (and dual-v1 when rotated).</summary>
        public PaymosWebhookVerificationResult DeliverSigned(string eventType) =>
            _harness.DeliverSignedWebhook(eventType);

        /// <summary>Delivers a signed webhook event signed exclusively with the rotated previous secret.</summary>
        public PaymosWebhookVerificationResult DeliverSignedWithPreviousSecret(string eventType) =>
            _harness.DeliverSignedWebhook(eventType, signWithPreviousSecret: true);

        /// <summary>Delivers a webhook with a tampered <c>v1</c> HMAC signature.</summary>
        public PaymosWebhookVerificationResult DeliverTampered(string eventType = "invoice.paid") =>
            _harness.DeliverSignedWebhook(eventType, tamperSignature: true);

        /// <summary>Delivers a webhook whose timestamp falls outside the replay tolerance window.</summary>
        public PaymosWebhookVerificationResult DeliverExpired(
            string eventType = "invoice.paid",
            long skewSeconds = PaymosCatalog.DefaultWebhookToleranceSeconds + 60)
        {
            if (skewSeconds <= 0)
            {
                throw new PaymosConfigurationException("Expired webhook skewSeconds must be a positive integer.");
            }

            var current = _harness.CurrentTimestampSeconds;
            var expiredTs = skewSeconds >= current ? 1L : current - skewSeconds;
            return _harness.DeliverSignedWebhook(eventType, timestampOverride: expiredTs);
        }

        /// <summary>Delivers a webhook using a forbidden non-canonical legacy header name.</summary>
        public PaymosWebhookVerificationResult DeliverWithForbiddenLegacyHeader(string eventType = "invoice.paid") =>
            _harness.DeliverSignedWebhook(eventType, useForbiddenLegacyHeader: true);

        /// <summary>Replays the exact last delivered webhook envelope to verify deduplication.</summary>
        public PaymosWebhookVerificationResult RedeliverLast() => _harness.RedeliverLastWebhook();

        /// <summary>Asserts that the most recent webhook delivery verified cleanly.</summary>
        public void AssertVerified()
        {
            if (LastResult is null || !LastResult.Valid)
            {
                throw new PaymosScenarioAssertionException(
                    $"Expected webhook verification to succeed, but failed with reason '{LastResult?.Reason ?? "none"}'.");
            }
        }

        /// <summary>Asserts that the most recent webhook delivery failed with the expected RFC 9457 status and code.</summary>
        public void AssertRejectedWithProblem(int expectedStatus, string expectedCode)
        {
            if (LastResult is null || LastResult.Valid)
            {
                throw new PaymosScenarioAssertionException(
                    $"Expected webhook verification to fail with HTTP {expectedStatus} [{expectedCode}], but verification succeeded.");
            }

            if (LastProblem is null)
            {
                throw new PaymosScenarioAssertionException(
                    $"Expected RFC 9457 ProblemDetails with HTTP {expectedStatus} [{expectedCode}], but no ProblemDetails was recorded.");
            }

            if (LastProblem.Status != expectedStatus || !string.Equals(LastProblem.Code, expectedCode, StringComparison.Ordinal))
            {
                throw new PaymosScenarioAssertionException(
                    $"Expected RFC 9457 HTTP {expectedStatus} [{expectedCode}], but received HTTP {LastProblem.Status} [{LastProblem.Code ?? "null"}].");
            }
        }
    }
}
