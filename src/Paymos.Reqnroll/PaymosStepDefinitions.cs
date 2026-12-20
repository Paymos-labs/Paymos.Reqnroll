using System;
using System.Collections.Generic;
using System.Globalization;
using Reqnroll;

namespace Paymos.Reqnroll
{
    /// <summary>
    /// Ready-to-use Reqnroll <c>[Binding]</c> step definitions for Paymos payment flows,
    /// deterministic Sandbox invoices, Payment Channels, refunds, HMAC-SHA256 webhook verification,
    /// dual-secret rotation, RFC 9457 Problem Details assertions, and checkout URL binding.
    /// </summary>
    [Binding]
    public sealed class PaymosStepDefinitions
    {
        private readonly IPaymosScenarioHarness _harness;
        private readonly PaymosWebhookTestContext _webhooks;
        private readonly IReqnrollOutputHelper _output;

        /// <summary>Initializes <see cref="PaymosStepDefinitions"/> via Reqnroll context injection.</summary>
        public PaymosStepDefinitions(
            IPaymosScenarioHarness harness,
            PaymosWebhookTestContext webhooks,
            IReqnrollOutputHelper output)
        {
            _harness = harness ?? throw new ArgumentNullException(nameof(harness));
            _webhooks = webhooks ?? throw new ArgumentNullException(nameof(webhooks));
            _output = output ?? throw new ArgumentNullException(nameof(output));
        }

        /// <summary>Configures a deterministic Sandbox primary webhook signing secret.</summary>
        [Given(@"^a Paymos sandbox webhook secret$")]
        public void GivenAPaymosSandboxWebhookSecret()
        {
            var secret = _harness.ConfigureSandboxWebhookSecret();
            _output.WriteLine($"Configured Paymos sandbox webhook secret: {secret}");
        }

        /// <summary>Configures a dual-secret webhook rotation window (primary + previous secret).</summary>
        [Given(@"^a Paymos dual-secret rotation window$")]
        public void GivenAPaymosDualSecretRotationWindow()
        {
            var (primary, previous) = _harness.ConfigureDualSecretRotation();
            _output.WriteLine($"Configured Paymos dual-secret rotation window: primary={primary} previous={previous}");
        }

        /// <summary>Creates a deterministic Sandbox invoice in the requested status, amount, and currency (without locking network).</summary>
        [Given(@"^a Paymos invoice in status ""([^""]+)"" for ""([^""]+)"" ""([^""]+)""$")]
        public void GivenAPaymosInvoiceWithoutNetwork(string status, string amount, string currency)
        {
            var invoice = _harness.CreateInvoice(status, amount, currency);
            _output.WriteLine($"Created Sandbox invoice {invoice.InvoiceId} ({invoice.Status.Value}) for {invoice.Order.Amount} {invoice.Order.Currency}");
        }

        /// <summary>Creates a deterministic Sandbox invoice in the requested status, amount, currency, and deposit network.</summary>
        [Given(@"^a Paymos invoice in status ""([^""]+)"" for ""([^""]+)"" ""([^""]+)"" on ""([^""]+)""$")]
        public void GivenAPaymosInvoiceOnNetwork(string status, string amount, string currency, string network)
        {
            var invoice = _harness.CreateInvoice(status, amount, currency, network);
            _output.WriteLine(
                $"Created Sandbox invoice {invoice.InvoiceId} ({invoice.Status.Value}) for {invoice.Order.Amount} {invoice.Order.Currency} on {invoice.Payment?.Network ?? network}");
        }

        /// <summary>Creates a deterministic Sandbox invoice using the short checkout domain (<c>https://pay.paymos.io/i/{id}</c>).</summary>
        [Given(@"^a Paymos invoice in status ""([^""]+)"" for ""([^""]+)"" ""([^""]+)"" on ""([^""]+)"" using short checkout URL$")]
        public void GivenAPaymosInvoiceOnNetworkShortUrl(string status, string amount, string currency, string network)
        {
            var invoice = _harness.CreateInvoice(status, amount, currency, network, useShortCheckoutDomain: true);
            _output.WriteLine($"Created Sandbox invoice {invoice.InvoiceId} with short URL {invoice.PaymentUrl}");
        }

        /// <summary>Creates a deterministic Sandbox Payment Channel on a comma-separated list of supported networks.</summary>
        [Given(@"^a Paymos payment channel for customer ""([^""]+)"" in status ""([^""]+)"" on ""([^""]+)""$")]
        public void GivenAPaymosPaymentChannel(string externalId, string status, string networksCsv)
        {
            var nets = ParseCsvNetworks(networksCsv);
            var channel = _harness.CreatePaymentChannel(externalId, status, nets);
            _output.WriteLine($"Created Sandbox payment channel {channel.Id} ({channel.Status}) for {channel.ExternalId}");
        }

        /// <summary>Delivers a signed Paymos webhook event for the current Sandbox invoice.</summary>
        [When(@"^Paymos delivers a signed ""([^""]+)"" webhook$")]
        public void WhenPaymosDeliversASignedWebhook(string eventType)
        {
            var result = _webhooks.DeliverSigned(eventType);
            _output.WriteLine(
                $"Delivered signed {eventType} webhook; valid={result.Valid}; header={_webhooks.LastEnvelope?.SignatureHeader}");
        }

        /// <summary>Delivers a signed Paymos webhook signed exclusively with the rotated previous secret.</summary>
        [When(@"^Paymos delivers a signed ""([^""]+)"" webhook signed with the previous secret$")]
        public void WhenPaymosDeliversSignedWebhookWithPreviousSecret(string eventType)
        {
            var result = _webhooks.DeliverSignedWithPreviousSecret(eventType);
            _output.WriteLine($"Delivered rotated-previous-secret {eventType} webhook; valid={result.Valid}");
        }

        /// <summary>Re-delivers the exact last signed webhook envelope to test <c>is_test</c>-partitioned deduplication.</summary>
        [When(@"^Paymos delivers the same signed webhook again$")]
        public void WhenPaymosDeliversTheSameSignedWebhookAgain()
        {
            var result = _webhooks.RedeliverLast();
            _output.WriteLine($"Re-delivered webhook {_webhooks.LastEnvelope?.EventId}; valid={result.Valid}; duplicate={_webhooks.WasDuplicate}");
        }

        /// <summary>Delivers a webhook carrying a tampered <c>X-Webhook-Signature</c> digest.</summary>
        [When(@"^Paymos delivers a tampered webhook signature$")]
        public void WhenPaymosDeliversATamperedWebhookSignature()
        {
            var result = _webhooks.DeliverTampered();
            _output.WriteLine($"Delivered tampered webhook; valid={result.Valid}; reason={result.Reason}");
        }

        /// <summary>Delivers a webhook carrying an expired timestamp outside the default 300-second replay tolerance.</summary>
        [When(@"^Paymos delivers an expired webhook timestamp$")]
        public void WhenPaymosDeliversAnExpiredWebhookTimestamp()
        {
            var result = _webhooks.DeliverExpired();
            _output.WriteLine($"Delivered expired webhook; valid={result.Valid}; skew={result.SkewSeconds}s");
        }

        /// <summary>Delivers a webhook carrying a timestamp skewed by the specified number of seconds.</summary>
        [When(@"^Paymos delivers an expired webhook timestamp skewed by (\d+) seconds$")]
        public void WhenPaymosDeliversAnExpiredWebhookTimestampSkewedBy(long skewSeconds)
        {
            var result = _webhooks.DeliverExpired(skewSeconds: skewSeconds);
            _output.WriteLine(string.Create(
                CultureInfo.InvariantCulture,
                $"Delivered skewed webhook ({skewSeconds}s); valid={result.Valid}; reason={result.Reason}"));
        }

        /// <summary>Delivers a webhook using a forbidden non-canonical legacy signature header name.</summary>
        [When(@"^Paymos delivers a webhook using a forbidden legacy signature header$")]
        public void WhenPaymosDeliversWebhookWithForbiddenLegacyHeader()
        {
            var result = _webhooks.DeliverWithForbiddenLegacyHeader();
            _output.WriteLine($"Delivered forbidden-legacy-header webhook; valid={result.Valid}; reason={result.Reason}");
        }

        /// <summary>Cancels the active Sandbox invoice with the provided reason (<c>1..500</c> UTF-16 code units).</summary>
        [When(@"^the merchant cancels the invoice with reason ""([^""]+)""$")]
        public void WhenTheMerchantCancelsTheInvoice(string reason)
        {
            var cancelled = _harness.TryCancelCurrentInvoice(reason);
            _output.WriteLine($"Cancel attempt completed; accepted={cancelled}; status={_harness.CurrentInvoice?.Status.Value}");
        }

        /// <summary>Creates a server-calculated Sandbox refund (<c>full</c> or <c>overpayment</c>) for the current invoice.</summary>
        [When(@"^the merchant requests a ""([^""]+)"" refund with external order id ""([^""]+)""$")]
        public void WhenTheMerchantRequestsARefund(string mode, string externalOrderId)
        {
            var parsedMode = mode.ToLowerInvariant() switch
            {
                "full" => PaymosRefundMode.Full,
                "overpayment" => PaymosRefundMode.Overpayment,
                _ => throw new PaymosConfigurationException("Refund mode must be 'full' or 'overpayment'."),
            };

            var refund = _harness.CreateRefundForCurrentInvoice(parsedMode, externalOrderId);
            _output.WriteLine($"Created Sandbox refund {refund.WithdrawalId} ({refund.Mode}) for {refund.Amount} {refund.Currency}");
        }

        /// <summary>Asserts that the most recent webhook verification succeeded.</summary>
        [Then(@"^the webhook verification should succeed$")]
        public void ThenTheWebhookVerificationShouldSucceed()
        {
            _webhooks.AssertVerified();
        }

        /// <summary>Asserts that the most recent webhook verification failed with the expected RFC 9457 status and error code.</summary>
        [Then(@"^the webhook verification should fail with RFC 9457 status (\d+) and code ""([^""]+)""$")]
        public void ThenTheWebhookVerificationShouldFailWithRfc9457(int status, string code)
        {
            _webhooks.AssertRejectedWithProblem(status, code);
        }

        /// <summary>Asserts that the most recent operation recorded an RFC 9457 Problem Details with the expected status and code.</summary>
        [Then(@"^the operation should fail with RFC 9457 status (\d+) and code ""([^""]+)""$")]
        public void ThenTheOperationShouldFailWithRfc9457(int status, string code)
        {
            var problem = _harness.LastProblemDetails;
            if (problem is null)
            {
                throw new PaymosScenarioAssertionException(string.Create(
                    CultureInfo.InvariantCulture,
                    $"Expected RFC 9457 ProblemDetails HTTP {status} [{code}], but none was recorded."));
            }

            if (problem.Status != status || !string.Equals(problem.Code, code, StringComparison.Ordinal))
            {
                throw new PaymosScenarioAssertionException(string.Create(
                    CultureInfo.InvariantCulture,
                    $"Expected RFC 9457 HTTP {status} [{code}], but got HTTP {problem.Status} [{problem.Code ?? "null"}]."));
            }
        }

        /// <summary>Asserts that the most recent webhook delivery was flagged as a duplicate.</summary>
        [Then(@"^the webhook delivery should be marked as duplicate$")]
        public void ThenTheWebhookDeliveryShouldBeMarkedAsDuplicate()
        {
            if (!_webhooks.WasDuplicate)
            {
                throw new PaymosScenarioAssertionException("Expected webhook delivery to be detected as a duplicate.");
            }
        }

        /// <summary>Asserts that the current Sandbox invoice is in the expected wire status.</summary>
        [Then(@"^the invoice state should be ""([^""]+)""$")]
        public void ThenTheInvoiceStateShouldBe(string expectedStatus)
        {
            var invoice = _harness.CurrentInvoice
                ?? throw new PaymosScenarioAssertionException("No active invoice exists in the scenario.");

            if (!string.Equals(invoice.Status.Value, expectedStatus, StringComparison.Ordinal))
            {
                throw new PaymosScenarioAssertionException(
                    $"Expected invoice state '{expectedStatus}', but was '{invoice.Status.Value}'.");
            }

            var expectedFinal = PaymosCatalog.IsTerminalInvoiceStatus(expectedStatus);
            if (invoice.IsFinal != expectedFinal)
            {
                throw new PaymosScenarioAssertionException(
                    $"Expected invoice is_final={expectedFinal} for status '{expectedStatus}', but was {invoice.IsFinal}.");
            }

            if (expectedFinal && !invoice.CompletedAt.HasValue)
            {
                throw new PaymosScenarioAssertionException(
                    $"Expected terminal invoice '{expectedStatus}' to set completed_at.");
            }
        }

        /// <summary>Asserts that a late-paid invoice preserved its terminal status unchanged and recorded <c>paid_late_at</c>.</summary>
        [Then(@"^the invoice should preserve terminal status ""([^""]+)"" with paid_late_at set$")]
        public void ThenTheInvoiceShouldPreserveTerminalStatusWithPaidLateAtSet(string expectedTerminalStatus)
        {
            var invoice = _harness.CurrentInvoice
                ?? throw new PaymosScenarioAssertionException("No active invoice exists in the scenario.");

            if (!string.Equals(invoice.Status.Value, expectedTerminalStatus, StringComparison.Ordinal))
            {
                throw new PaymosScenarioAssertionException(
                    $"Expected late-paid invoice to preserve terminal status '{expectedTerminalStatus}', but was '{invoice.Status.Value}'.");
            }

            if (!invoice.IsFinal || !invoice.CompletedAt.HasValue)
            {
                throw new PaymosScenarioAssertionException(
                    "Expected late-paid invoice to remain terminal with completed_at preserved.");
            }

            if (!invoice.PaidLateAt.HasValue || invoice.PaidLateAt.Value <= 0)
            {
                throw new PaymosScenarioAssertionException(
                    "Expected late-paid invoice to have a positive paid_late_at Unix timestamp.");
            }

            if (invoice.ExpiresAt.HasValue && invoice.PaidLateAt.Value < invoice.ExpiresAt.Value)
            {
                throw new PaymosScenarioAssertionException(string.Create(
                    CultureInfo.InvariantCulture,
                    $"Expected late-paid timestamp {invoice.PaidLateAt.Value} to be >= expires_at {invoice.ExpiresAt.Value}."));
            }
        }

        /// <summary>Asserts that the current invoice's payment section carries the expected signed <c>chain_id</c>.</summary>
        [Then(@"^the invoice payment chain id should be (-?\d+)$")]
        public void ThenTheInvoicePaymentChainIdShouldBe(long expectedChainId)
        {
            var invoice = _harness.CurrentInvoice
                ?? throw new PaymosScenarioAssertionException("No active invoice exists in the scenario.");
            if (invoice.Payment is null)
            {
                throw new PaymosScenarioAssertionException("Current invoice does not have a payment section.");
            }

            if (invoice.Payment.ChainId != expectedChainId)
            {
                throw new PaymosScenarioAssertionException(string.Create(
                    CultureInfo.InvariantCulture,
                    $"Expected payment chain_id {expectedChainId}, but was {invoice.Payment.ChainId}."));
            }
        }

        /// <summary>Asserts that the current invoice's Hosted Checkout URL is allowlisted and strictly bound to <c>invoice_id</c>.</summary>
        [Then(@"^the Paymos checkout URL should match the invoice$")]
        public void ThenThePaymosCheckoutUrlShouldMatchTheInvoice()
        {
            var invoice = _harness.CurrentInvoice
                ?? throw new PaymosScenarioAssertionException("No active invoice exists in the scenario.");

            try
            {
                PaymosCheckoutUrls.ValidateHostedCheckoutUrl(invoice.PaymentUrl, invoice.InvoiceId);
            }
            catch (PaymosConfigurationException ex)
            {
                throw new PaymosScenarioAssertionException("Hosted Checkout URL failed allowlist or invoice_id binding validation.", ex);
            }
        }

        /// <summary>Asserts that a provisioning Payment Channel network omits both <c>address</c> and token <c>minimum_deposit</c>.</summary>
        [Then(@"^the payment channel network ""([^""]+)"" should omit address and minimum deposit$")]
        public void ThenThePaymentChannelNetworkShouldOmitAddressAndMinimumDeposit(string networkCode)
        {
            var channel = _harness.LastPaymentChannel
                ?? throw new PaymosScenarioAssertionException("No Payment Channel exists in the scenario.");

            PaymosPaymentChannelNetwork? matched = null;
            for (var i = 0; i < channel.Networks.Count; i++)
            {
                if (string.Equals(channel.Networks[i].Network, networkCode, StringComparison.OrdinalIgnoreCase))
                {
                    matched = channel.Networks[i];
                    break;
                }
            }

            if (matched is null)
            {
                throw new PaymosScenarioAssertionException($"Payment Channel does not contain network '{networkCode}'.");
            }

            if (!string.Equals(matched.Status, "provisioning", StringComparison.Ordinal))
            {
                throw new PaymosScenarioAssertionException($"Expected network '{networkCode}' to be provisioning, but was '{matched.Status}'.");
            }

            if (matched.Address is not null)
            {
                throw new PaymosScenarioAssertionException($"Expected provisioning network '{networkCode}' to omit address.");
            }

            for (var t = 0; t < matched.Tokens.Count; t++)
            {
                if (matched.Tokens[t].MinimumDeposit is not null)
                {
                    throw new PaymosScenarioAssertionException(
                        $"Expected provisioning network '{networkCode}' token '{matched.Tokens[t].Symbol}' to omit minimum_deposit.");
                }
            }
        }

        /// <summary>Asserts that every line captured by <see cref="PaymosRedactingOutputHelper"/> is free of all active scenario secrets.</summary>
        [Then(@"^the redacted output should not contain any active secrets$")]
        public void ThenTheRedactedOutputShouldNotContainAnyActiveSecrets()
        {
            if (_output is not PaymosRedactingOutputHelper redacting)
            {
                throw new PaymosScenarioAssertionException(
                    "IReqnrollOutputHelper was not decorated with PaymosRedactingOutputHelper.");
            }

            var secrets = _harness.GetRegisteredSecrets();
            var lines = redacting.CapturedLines;
            for (var i = 0; i < lines.Count; i++)
            {
                for (var s = 0; s < secrets.Count; s++)
                {
                    if (lines[i].Contains(secrets[s], StringComparison.Ordinal))
                    {
                        throw new PaymosScenarioAssertionException(string.Create(
                            CultureInfo.InvariantCulture,
                            $"Redacted scenario output leaked an active secret on line {i + 1}."));
                    }
                }
            }
        }

        private static string[] ParseCsvNetworks(string csv)
        {
            var parts = csv.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
            if (parts.Length == 0)
            {
                throw new PaymosConfigurationException("At least one network must be specified.");
            }
            return parts;
        }
    }
}
