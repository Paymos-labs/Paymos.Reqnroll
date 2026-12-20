using System;
using System.Collections.Generic;
using System.Collections.ObjectModel;
using System.Text;

namespace Paymos.Reqnroll
{
    /// <summary>
    /// Default per-scenario isolated implementation of <see cref="IPaymosScenarioHarness"/>.
    /// Enforces strictly <c>is_test: true</c> Sandbox isolation, exact <c>Invoice.cs</c> transition guards,
    /// <c>invoice.paid_late</c> terminal-status preservation, dual-secret rotation, <c>is_test</c>-partitioned
    /// webhook deduplication, and automatic secret registration for output scrubbing.
    /// </summary>
    public sealed class PaymosScenarioContext : IPaymosScenarioHarness
    {
        private readonly Dictionary<string, PaymosInvoice> _invoices = new Dictionary<string, PaymosInvoice>(StringComparer.Ordinal);
        private readonly HashSet<string> _registeredSecrets = new HashSet<string>(StringComparer.Ordinal);
        private readonly object _secretGate = new object();

        /// <inheritdoc />
        public PaymosDeterministicFixtures Fixtures { get; }

        /// <inheritdoc />
        public long CurrentTimestampSeconds { get; set; } = PaymosDeterministicFixtures.DefaultBaseTimestampSeconds;

        /// <inheritdoc />
        public int WebhookToleranceSeconds { get; set; } = PaymosCatalog.DefaultWebhookToleranceSeconds;

        /// <inheritdoc />
        public string? PrimaryWebhookSecret { get; private set; }

        /// <inheritdoc />
        public string? PreviousWebhookSecret { get; private set; }

        /// <inheritdoc />
        public string SandboxPaymentApiKey { get; }

        /// <inheritdoc />
        public string SandboxApiSecret { get; }

        /// <inheritdoc />
        public PaymosWebhookDeduplicator Deduplicator { get; }

        /// <inheritdoc />
        public PaymosInvoice? CurrentInvoice { get; private set; }

        /// <inheritdoc />
        public IReadOnlyDictionary<string, PaymosInvoice> TrackedInvoices =>
            new ReadOnlyDictionary<string, PaymosInvoice>(_invoices);

        /// <inheritdoc />
        public PaymosPaymentChannel? LastPaymentChannel { get; private set; }

        /// <inheritdoc />
        public PaymosRefund? LastRefund { get; private set; }

        /// <inheritdoc />
        public PaymosSignedWebhookEnvelope? LastDeliveredEnvelope { get; private set; }

        /// <inheritdoc />
        public PaymosWebhookVerificationResult? LastVerificationResult { get; private set; }

        /// <inheritdoc />
        public PaymosWebhookEvent? LastVerifiedEvent { get; private set; }

        /// <inheritdoc />
        public PaymosProblemDetails? LastProblemDetails { get; private set; }

        /// <inheritdoc />
        public bool LastDeliveryWasDuplicate { get; private set; }

        /// <summary>Initializes an isolated Sandbox-only scenario harness.</summary>
        public PaymosScenarioContext(ulong seed = PaymosDeterministicFixtures.DefaultSeed)
        {
            Fixtures = new PaymosDeterministicFixtures(seed);
            Deduplicator = new PaymosWebhookDeduplicator();
            SandboxPaymentApiKey = Fixtures.NextSandboxApiKey(PaymosKeyRole.Payment);
            SandboxApiSecret = Fixtures.NextSandboxApiSecret();
            RegisterSecretForRedaction(SandboxPaymentApiKey);
            RegisterSecretForRedaction(SandboxApiSecret);
        }

        /// <inheritdoc />
        public string ConfigureSandboxWebhookSecret(string? customSecret = null)
        {
            var resolved = customSecret is not null
                ? PaymosRedactor.ValidateWebhookSecret(customSecret)
                : Fixtures.NextSandboxWebhookSecret();

            PrimaryWebhookSecret = resolved;
            PreviousWebhookSecret = null;
            RegisterSecretForRedaction(resolved);
            return resolved;
        }

        /// <inheritdoc />
        public (string PrimarySecret, string PreviousSecret) ConfigureDualSecretRotation(
            string? primarySecret = null,
            string? previousSecret = null)
        {
            var primary = primarySecret is not null
                ? PaymosRedactor.ValidateWebhookSecret(primarySecret)
                : Fixtures.NextSandboxWebhookSecret();
            var previous = previousSecret is not null
                ? PaymosRedactor.ValidateWebhookSecret(previousSecret)
                : Fixtures.NextSandboxWebhookSecret();

            PrimaryWebhookSecret = primary;
            PreviousWebhookSecret = previous;
            RegisterSecretForRedaction(primary);
            RegisterSecretForRedaction(previous);
            return (primary, previous);
        }

        /// <inheritdoc />
        public void RegisterSecretForRedaction(string? secret)
        {
            if (string.IsNullOrEmpty(secret) || secret.Length < PaymosRedactor.MinExplicitSecretLength)
            {
                return;
            }

            lock (_secretGate)
            {
                _registeredSecrets.Add(secret);
            }
        }

        /// <inheritdoc />
        public IReadOnlyList<string> GetRegisteredSecrets()
        {
            lock (_secretGate)
            {
                if (_registeredSecrets.Count == 0)
                {
                    return Array.Empty<string>();
                }

                var snapshot = new string[_registeredSecrets.Count];
                _registeredSecrets.CopyTo(snapshot);
                return Array.AsReadOnly(snapshot);
            }
        }

        /// <inheritdoc />
        public PaymosInvoice CreateInvoice(
            string status,
            string amount,
            string currency,
            string? network = null,
            string? paymentCurrency = null,
            bool useShortCheckoutDomain = false)
        {
            var invoice = Fixtures.CreateSandboxInvoice(
                status: status,
                amount: amount,
                currency: currency,
                network: network,
                paymentCurrency: paymentCurrency,
                useShortCheckoutDomain: useShortCheckoutDomain,
                createdAtSeconds: CurrentTimestampSeconds);

            _invoices[invoice.InvoiceId] = invoice;
            CurrentInvoice = invoice;
            LastProblemDetails = null;
            return invoice;
        }

        /// <inheritdoc />
        public PaymosPaymentChannel CreatePaymentChannel(
            string externalId,
            string status,
            IReadOnlyList<string> networks,
            decimal appliedFeePercent = PaymosCatalog.StandardProcessingFeePercent)
        {
            var channel = Fixtures.CreateSandboxPaymentChannel(
                externalId: externalId,
                status: status,
                networks: networks,
                appliedFeePercent: appliedFeePercent,
                createdAtSeconds: CurrentTimestampSeconds);

            LastPaymentChannel = channel;
            LastProblemDetails = null;
            return channel;
        }

        /// <inheritdoc />
        public bool TryCancelCurrentInvoice(string reason)
        {
            if (CurrentInvoice is null)
            {
                throw new PaymosConfigurationException("No active invoice exists in the scenario.");
            }

            // Validate cancel payload (1..500 UTF-16 code units)
            PaymosPayloads.SerializeCancelReasonPayload(reason);

            if (CurrentInvoice.Status == PaymosInvoiceStatus.Cancelled)
            {
                // Idempotent cancel no-op matching CancelInvoiceHandler.cs
                LastProblemDetails = null;
                return true;
            }

            if (CurrentInvoice.Status != PaymosInvoiceStatus.AwaitingClient)
            {
                LastProblemDetails = PaymosProblemDetails.Build(
                    status: 409,
                    code: "invoice_cannot_be_cancelled",
                    detail: $"Invoice cannot be cancelled in status {CurrentInvoice.Status.Value}. Only invoices awaiting client can be cancelled.");
                return false;
            }

            var updated = CurrentInvoice with
            {
                Status = PaymosInvoiceStatus.Cancelled,
                IsFinal = true,
                CompletedAt = CurrentTimestampSeconds,
                UpdatedAt = CurrentTimestampSeconds,
            };

            _invoices[updated.InvoiceId] = updated;
            CurrentInvoice = updated;
            LastProblemDetails = null;
            return true;
        }

        /// <inheritdoc />
        public PaymosRefund CreateRefundForCurrentInvoice(
            PaymosRefundMode mode,
            string externalOrderId,
            string? amountOverride = null)
        {
            if (CurrentInvoice is null)
            {
                throw new PaymosConfigurationException("No active invoice exists in the scenario.");
            }

            // Validate strict 3-field wire request (1..200 UTF-16 code units, no wgt_ ban)
            PaymosPayloads.SerializeCreateRefundPayload(
                new PaymosCreateRefundRequest(CurrentInvoice.InvoiceId, mode, externalOrderId));

            var refund = Fixtures.CreateSandboxRefund(
                CurrentInvoice,
                mode,
                externalOrderId,
                amountOverride,
                CurrentTimestampSeconds);

            LastRefund = refund;
            LastProblemDetails = null;
            return refund;
        }

        /// <inheritdoc />
        public PaymosWebhookVerificationResult DeliverSignedWebhook(
            string eventType,
            bool signWithPreviousSecret = false,
            long? timestampOverride = null,
            string? customEventId = null,
            bool tamperSignature = false,
            bool useForbiddenLegacyHeader = false)
        {
            if (string.IsNullOrEmpty(PrimaryWebhookSecret))
            {
                ConfigureSandboxWebhookSecret();
            }

            if (CurrentInvoice is null)
            {
                throw new PaymosConfigurationException("No active invoice exists in the scenario to build a webhook payload.");
            }

            if (!PaymosCatalog.IsWebhookEvent(eventType))
            {
                throw new PaymosConfigurationException($"Unsupported Paymos webhook event type: {eventType}.");
            }

            var signingSecret = signWithPreviousSecret
                ? (PreviousWebhookSecret ?? throw new PaymosConfigurationException("Dual-secret rotation is not configured."))
                : PrimaryWebhookSecret!;

            var secondarySecret = !signWithPreviousSecret && PreviousWebhookSecret is not null
                ? PreviousWebhookSecret
                : null;

            var deliveryTs = timestampOverride ?? CurrentTimestampSeconds;
            if (string.Equals(eventType, "invoice.paid_late", StringComparison.Ordinal))
            {
                var minLateTs = CurrentInvoice.ExpiresAt ?? CurrentInvoice.CompletedAt ?? CurrentInvoice.CreatedAt;
                if (timestampOverride.HasValue)
                {
                    if (timestampOverride.Value < minLateTs)
                    {
                        throw new PaymosConfigurationException(
                            "invoice.paid_late timestamp must be greater than or equal to the invoice expires_at / completed_at timestamp.");
                    }
                }
                else if (deliveryTs < minLateTs)
                {
                    CurrentTimestampSeconds = minLateTs;
                    deliveryTs = minLateTs;
                }
            }

            var candidateInvoice = ProjectInvoiceForEvent(CurrentInvoice, eventType, deliveryTs);
            var envelope = Fixtures.BuildSignedInvoiceWebhook(
                eventType: eventType,
                invoice: candidateInvoice,
                signingSecret: signingSecret,
                timestampSeconds: deliveryTs,
                secondarySecret: secondarySecret,
                eventId: customEventId);

            if (tamperSignature)
            {
                envelope = envelope with
                {
                    SignatureHeader = $"t={deliveryTs},v1={new string('0', 64)}",
                };
            }

            return ProcessDelivery(envelope, useForbiddenLegacyHeader);
        }

        /// <summary>
        /// Verifies and processes an externally constructed <see cref="PaymosSignedWebhookEnvelope"/>
        /// through the scenario's verification, Sandbox (<c>is_test: true</c>) guard, deduplication, and transition pipeline.
        /// </summary>
        public PaymosWebhookVerificationResult DeliverWebhookEnvelope(
            PaymosSignedWebhookEnvelope envelope,
            bool useForbiddenLegacyHeader = false)
        {
            ArgumentNullException.ThrowIfNull(envelope);
            if (string.IsNullOrEmpty(PrimaryWebhookSecret))
            {
                ConfigureSandboxWebhookSecret();
            }

            return ProcessDelivery(envelope, useForbiddenLegacyHeader);
        }

        /// <inheritdoc />
        public PaymosWebhookVerificationResult RedeliverLastWebhook()
        {
            if (LastDeliveredEnvelope is null)
            {
                throw new PaymosConfigurationException("No webhook has been delivered yet in this scenario.");
            }

            return ProcessDelivery(LastDeliveredEnvelope, useForbiddenLegacyHeader: false);
        }

        /// <inheritdoc />
        public long AdvanceClock(long seconds)
        {
            if (seconds < 0)
            {
                throw new PaymosConfigurationException("Clock advancement must be non-negative.");
            }

            if (seconds > PaymosCatalog.MaxUnixTimestamp - CurrentTimestampSeconds)
            {
                throw new PaymosConfigurationException(
                    $"Clock advancement would exceed maximum supported Unix timestamp ({PaymosCatalog.MaxUnixTimestamp}).");
            }

            CurrentTimestampSeconds = checked(CurrentTimestampSeconds + seconds);
            return CurrentTimestampSeconds;
        }

        private PaymosWebhookVerificationResult ProcessDelivery(
            PaymosSignedWebhookEnvelope envelope,
            bool useForbiddenLegacyHeader)
        {
            LastDeliveredEnvelope = envelope;
            LastDeliveryWasDuplicate = false;

            var headerName = useForbiddenLegacyHeader
                ? string.Join("-", "X", "Paymos", "Signature")
                : PaymosCatalog.WebhookSignatureHeader;

            var headers = new[]
            {
                new KeyValuePair<string, string>(headerName, envelope.SignatureHeader),
            };

            var rawBytes = Encoding.UTF8.GetBytes(envelope.RawBody);
            var verification = PaymosWebhookVerifier.VerifyFromHeaders(
                rawBytes,
                headers,
                PrimaryWebhookSecret,
                PreviousWebhookSecret,
                WebhookToleranceSeconds,
                CurrentTimestampSeconds);

            LastVerificationResult = verification;
            if (!verification.Valid)
            {
                LastVerifiedEvent = null;
                LastProblemDetails = PaymosProblemDetails.FromWebhookFailure(verification.Reason);
                return verification;
            }

            PaymosWebhookEvent parsedEvent;
            try
            {
                parsedEvent = PaymosWebhookVerifier.ParseEvent(
                    rawBytes,
                    envelope.SignatureHeader,
                    new[] { PrimaryWebhookSecret! },
                    PreviousWebhookSecret,
                    WebhookToleranceSeconds,
                    CurrentTimestampSeconds,
                    requireKnownEventType: true);
            }
            catch (PaymosWebhookPayloadException ex)
            {
                LastVerifiedEvent = null;
                LastProblemDetails = PaymosProblemDetails.FromWebhookFailure(ex.Reason);
                LastVerificationResult = new PaymosWebhookVerificationResult(Valid: false, Reason: ex.Reason, Message: ex.Message);
                return LastVerificationResult;
            }

            if (parsedEvent.IsTest == false)
            {
                LastVerifiedEvent = null;
                LastProblemDetails = PaymosProblemDetails.Build(
                    status: 400,
                    code: "sandbox_only",
                    detail: "Paymos.Reqnroll scenario harness only accepts Sandbox (is_test: true) webhooks.");
                LastVerificationResult = new PaymosWebhookVerificationResult(
                    Valid: false,
                    Reason: "sandbox_only",
                    Message: "Non-Sandbox (is_test: false) webhooks are rejected by Paymos.Reqnroll.");
                return LastVerificationResult;
            }

            LastVerifiedEvent = parsedEvent;
            var isTest = parsedEvent.IsTest ?? true;
            if (!Deduplicator.TryAcquire(parsedEvent.EventId, isTest))
            {
                LastDeliveryWasDuplicate = true;
                LastProblemDetails = null;
                return verification;
            }

            // Clear any prior error BEFORE applying the state transition so 409 invalid_status_transition is preserved.
            LastProblemDetails = null;

            // Apply monotonic state transition to tracked invoice ONLY after verification succeeds
            if (CurrentInvoice is not null && parsedEvent.EventType.StartsWith("invoice.", StringComparison.Ordinal))
            {
                ApplyVerifiedInvoiceEvent(parsedEvent);
            }

            return verification;
        }

        private void ApplyVerifiedInvoiceEvent(PaymosWebhookEvent parsedEvent)
        {
            var current = CurrentInvoice!;
            if (string.Equals(parsedEvent.EventType, "invoice.paid_late", StringComparison.Ordinal))
            {
                if (!PaymosCatalog.CanMarkPaidLate(current.Status.Value, current.Payment is not null))
                {
                    throw new PaymosScenarioAssertionException(
                        $"Cannot mark invoice {current.InvoiceId} as paid_late in status '{current.Status.Value}'.");
                }

                // Write-once monotonic paid_late_at: never modifies terminal status or completed_at!
                if (current.PaidLateAt.HasValue)
                {
                    return;
                }

                var lateTs = parsedEvent.Data.TryGetProperty("paid_late_at", out var lateProp) && lateProp.TryGetInt64(out var lVal)
                    ? lVal
                    : parsedEvent.OccurredAt;

                var minLateTs = current.ExpiresAt ?? current.CompletedAt ?? current.CreatedAt;
                if (lateTs < minLateTs)
                {
                    throw new PaymosScenarioAssertionException(
                        $"Late payment timestamp {lateTs} must be >= invoice expiration/completion timestamp {minLateTs}.");
                }

                var marked = current with
                {
                    PaidLateAt = lateTs,
                    UpdatedAt = Math.Max(current.UpdatedAt, lateTs),
                };
                _invoices[marked.InvoiceId] = marked;
                CurrentInvoice = marked;
                return;
            }

            var targetStatus = MapInvoiceEventToStatus(parsedEvent.EventType);
            if (targetStatus is null)
            {
                return;
            }

            if (!PaymosCatalog.CanTransitionInvoiceStatus(current.Status.Value, targetStatus))
            {
                LastProblemDetails = PaymosProblemDetails.Build(
                    status: 409,
                    code: "invalid_status_transition",
                    detail: $"Cannot transition invoice from '{current.Status.Value}' to '{targetStatus}'.");
                return;
            }

            var updated = ProjectInvoiceForEvent(current, parsedEvent.EventType, parsedEvent.OccurredAt);
            _invoices[updated.InvoiceId] = updated;
            CurrentInvoice = updated;
        }

        private PaymosInvoice ProjectInvoiceForEvent(PaymosInvoice current, string eventType, long eventTs)
        {
            if (string.Equals(eventType, "invoice.paid_late", StringComparison.Ordinal))
            {
                if (!PaymosCatalog.CanMarkPaidLate(current.Status.Value, current.Payment is not null))
                {
                    throw new PaymosConfigurationException(
                        $"invoice.paid_late requires terminal status expired, underpaid, or cancelled with payment terms (current: {current.Status.Value}).");
                }

                var minLateTs = current.ExpiresAt ?? current.CompletedAt ?? current.CreatedAt;
                if (eventTs < minLateTs)
                {
                    throw new PaymosConfigurationException(
                        $"invoice.paid_late timestamp {eventTs} must be >= invoice expiration/completion timestamp {minLateTs}.");
                }

                return current with
                {
                    PaidLateAt = current.PaidLateAt ?? eventTs,
                    UpdatedAt = Math.Max(current.UpdatedAt, eventTs),
                };
            }

            var targetStatus = MapInvoiceEventToStatus(eventType);
            if (targetStatus is null)
            {
                return current;
            }

            var isFinal = PaymosCatalog.IsTerminalInvoiceStatus(targetStatus);
            var payment = current.Payment;
            if (payment is null && targetStatus != "awaiting_client" && targetStatus != "cancelled" && targetStatus != "expired")
            {
                var payCurrency = PaymosCatalog.IsCryptoCurrency(current.Order.Currency) ? current.Order.Currency : "USDT";
                var payNetwork = current.Order.Network ?? PaymosCatalog.GetNetworksForCryptoAsset(payCurrency)[0];
                var payScale = PaymosCatalog.CryptoMinorUnits[payCurrency];
                var expectedMinor = PaymosCatalog.IsCryptoCurrency(current.Order.Currency)
                    ? PaymosDeterministicFixtures.DecimalStringToMinorUnits(current.Order.Amount, payScale)
                    : PaymosDeterministicFixtures.ConvertOrderToCryptoMinorUnits(current.Order.Amount, current.Order.Currency, payCurrency, payScale);
                payment = Fixtures.BuildInvoicePayment(
                    status: targetStatus,
                    currency: payCurrency,
                    network: payNetwork,
                    chainId: PaymosCatalog.GetChainId(payNetwork)!.Value,
                    contractAddress: PaymosCatalog.GetTokenContractAddress(payCurrency, payNetwork),
                    depositAddress: Fixtures.NextNetworkAddress(payNetwork),
                    expectedMinor: expectedMinor,
                    expectedStr: PaymosCatalog.FormatMinorDecimal(expectedMinor, payScale),
                    payScale: payScale,
                    exchangeRate: PaymosCatalog.IsFiatCurrency(current.Order.Currency) ? "1.00" : null,
                    createdAtSeconds: current.CreatedAt,
                    updatedAtSeconds: eventTs);
            }
            else if (payment is not null)
            {
                var payScale = PaymosCatalog.CryptoMinorUnits[payment.Currency];
                var expectedMinor = PaymosDeterministicFixtures.DecimalStringToMinorUnits(payment.Expected, payScale);
                payment = Fixtures.BuildInvoicePayment(
                    status: targetStatus,
                    currency: payment.Currency,
                    network: payment.Network,
                    chainId: payment.ChainId,
                    contractAddress: payment.ContractAddress,
                    depositAddress: payment.Address ?? Fixtures.NextNetworkAddress(payment.Network),
                    expectedMinor: expectedMinor,
                    expectedStr: payment.Expected,
                    payScale: payScale,
                    exchangeRate: payment.ExchangeRate,
                    createdAtSeconds: current.CreatedAt,
                    updatedAtSeconds: eventTs);
            }

            long? completedAt = null;
            if (isFinal)
            {
                var baseCompleted = targetStatus is "expired" or "underpaid"
                    ? Math.Max(eventTs, current.ExpiresAt ?? eventTs)
                    : eventTs;
                completedAt = current.CompletedAt ?? baseCompleted;
            }

            return current with
            {
                Status = new PaymosInvoiceStatus(targetStatus),
                IsFinal = isFinal,
                Payment = payment,
                UpdatedAt = Math.Max(current.UpdatedAt, completedAt ?? eventTs),
                CompletedAt = completedAt,
            };
        }

        private static string? MapInvoiceEventToStatus(string eventType) =>
            eventType switch
            {
                "invoice.awaiting_payment" => "awaiting_payment",
                "invoice.confirming" => "confirming",
                "invoice.underpaid_waiting" => "underpaid_waiting",
                "invoice.paid" => "paid",
                "invoice.paid_over" => "paid_over",
                "invoice.underpaid" => "underpaid",
                "invoice.expired" => "expired",
                "invoice.cancelled" => "cancelled",
                _ => null,
            };
    }
}
