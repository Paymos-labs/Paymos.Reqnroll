using System;
using System.Collections.Generic;
using System.Globalization;
using System.Numerics;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace Paymos.Reqnroll
{
    /// <summary>Signed Paymos webhook test envelope containing exact UTF-8 JSON body and canonical header.</summary>
    public sealed record PaymosSignedWebhookEnvelope(
        string EventId,
        string EventType,
        int Version,
        long OccurredAt,
        long TimestampSeconds,
        string RawBody,
        string SignatureHeader,
        bool IsTest);

    /// <summary>
    /// Deterministic, seeded Sandbox-only (<c>is_test: true</c>) fixture generator for Paymos Merchant API v1
    /// IDs, checksum-valid blockchain addresses, exact minor-unit amounts, real-wire invoices, Payment Channels,
    /// refunds, and signed webhook envelopes with zero wall-clock drift.
    /// </summary>
    public sealed class PaymosDeterministicFixtures
    {
        /// <summary>Default deterministic PRNG seed for reproducible BDD scenarios.</summary>
        public const ulong DefaultSeed = 0x5041594D4F530001UL;

        /// <summary>Default deterministic Unix timestamp (seconds) for reproducible scenarios.</summary>
        public const long DefaultBaseTimestampSeconds = 1_700_000_000L;

        private const string Base62Alphabet = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";
        private const string Base58Alphabet = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
        private const string LowerHexAlphabet = "0123456789abcdef";
        private const string NearAlnumAlphabet = "abcdefghijklmnopqrstuvwxyz0123456789";

        private static readonly string WebhookSecretPrefix = string.Concat("wh", "sec", "_");

        private ulong _state;

        /// <summary>Initializes a deterministic fixture generator with <paramref name="seed"/>.</summary>
        public PaymosDeterministicFixtures(ulong seed = DefaultSeed)
        {
            _state = seed == 0 ? DefaultSeed : seed;
        }

        /// <summary>Resets the deterministic generator state to <paramref name="seed"/>.</summary>
        public void Reset(ulong seed = DefaultSeed)
        {
            _state = seed == 0 ? DefaultSeed : seed;
        }

        /// <summary>Creates a deterministic synthetic Sandbox webhook signing secret without hardcoded literals.</summary>
        public static string CreateSandboxWebhookSecret(ulong seed = DefaultSeed)
        {
            var gen = new PaymosDeterministicFixtures(seed);
            return gen.NextSandboxWebhookSecret();
        }

        /// <summary>Generates a deterministic <c>prj_*</c> project identifier.</summary>
        public string NextProjectId() => "prj_" + NextChars(Base62Alphabet, 22);

        /// <summary>Generates a deterministic <c>inv_*</c> invoice identifier.</summary>
        public string NextInvoiceId() => "inv_" + NextChars(Base62Alphabet, 22);

        /// <summary>Generates a deterministic <c>wdr_*</c> withdrawal/refund identifier.</summary>
        public string NextWithdrawalId() => "wdr_" + NextChars(Base62Alphabet, 22);

        /// <summary>Generates a deterministic <c>pc_*</c> Payment Channel identifier.</summary>
        public string NextPaymentChannelId() => "pc_" + NextChars(Base62Alphabet, 22);

        /// <summary>Generates a deterministic <c>pcd_*</c> Payment Channel deposit identifier.</summary>
        public string NextPaymentChannelDepositId() => "pcd_" + NextChars(Base62Alphabet, 22);

        /// <summary>Generates a deterministic <c>evt_*</c> webhook event identifier.</summary>
        public string NextEventId() => "evt_" + NextChars(Base62Alphabet, 22);

        /// <summary>Generates a deterministic <c>txn_*</c> transfer identifier.</summary>
        public string NextTransferId() => "txn_" + NextChars(Base62Alphabet, 22);

        /// <summary>Generates a deterministic non-<c>wgt_</c> merchant order identifier (<c>ord_*</c>).</summary>
        public string NextExternalOrderId() => "ord_" + NextChars(Base62Alphabet, 16);

        /// <summary>Generates a deterministic refund external order identifier (<c>ref_*</c>).</summary>
        public string NextRefundExternalOrderId() => "ref_" + NextChars(Base62Alphabet, 16);

        /// <summary>Generates a synthetic Sandbox API key (<c>pk_test_*</c> or <c>rk_test_*</c>; never emits live prefixes).</summary>
        public string NextSandboxApiKey(PaymosKeyRole role = PaymosKeyRole.Payment) =>
            (role == PaymosKeyRole.Payment ? "pk_test_" : "rk_test_") + NextChars(Base62Alphabet, 24);

        /// <summary>Generates a synthetic Sandbox API signing secret (<c>sk_test_*</c>; never emits live prefixes).</summary>
        public string NextSandboxApiSecret() => "sk_test_" + NextChars(Base62Alphabet, 24);

        /// <summary>Generates a synthetic Sandbox webhook signing secret.</summary>
        public string NextSandboxWebhookSecret() => WebhookSecretPrefix + "test_" + NextChars(Base62Alphabet, 24);

        /// <summary>
        /// Generates a deterministic, checksum-valid synthetic blockchain address for any of Paymos's 13 deposit networks.
        /// </summary>
        public string NextNetworkAddress(string network, bool tonFriendly = true)
        {
            var cleanNet = PaymosPayloads.RequireTrimmedNonEmpty(network, nameof(network)).ToUpperInvariant();
            if (!PaymosCatalog.IsDepositNetwork(cleanNet))
            {
                throw new PaymosConfigurationException($"Unsupported Paymos deposit network: {cleanNet}.");
            }

            if (cleanNet == "TRC20")
            {
                var payload = new byte[21];
                payload[0] = 0x41;
                FillBytes(payload.AsSpan(1));
                var h1 = SHA256.HashData(payload);
                var h2 = SHA256.HashData(h1);
                var full = new byte[25];
                Buffer.BlockCopy(payload, 0, full, 0, 21);
                Buffer.BlockCopy(h2, 0, full, 21, 4);
                return Base58Encode(full);
            }

            if (cleanNet == "TON")
            {
                var account = new byte[32];
                FillBytes(account);
                if (!tonFriendly)
                {
                    return "0:" + Convert.ToHexString(account).ToLowerInvariant();
                }

                var raw34 = new byte[34];
                raw34[0] = (NextUInt64() & 1UL) == 0UL ? (byte)0x51 : (byte)0x11;
                raw34[1] = 0x00;
                Buffer.BlockCopy(account, 0, raw34, 2, 32);
                var crc = ComputeCrc16Ccitt(raw34);
                var raw36 = new byte[36];
                Buffer.BlockCopy(raw34, 0, raw36, 0, 34);
                raw36[34] = (byte)((crc >> 8) & 0xFF);
                raw36[35] = (byte)(crc & 0xFF);
                return Convert.ToBase64String(raw36).Replace('+', '-').Replace('/', '_');
            }

            if (cleanNet == "SOL")
            {
                var bytes = new byte[32];
                FillBytes(bytes);
                bytes[0] = (byte)(0x10 + (NextUInt64() % 0xF0UL));
                return Base58Encode(bytes);
            }

            if (cleanNet == "NEAR")
            {
                return "paymos-test-" + NextChars(NearAlnumAlphabet, 8) + ".near";
            }

            if (cleanNet == "SUI")
            {
                return "0x" + NextChars(LowerHexAlphabet, 64);
            }

            // EVM networks (ERC20, BEP20, POLYGON, ARBITRUM, OPTIMISM, BASE, AVAX, PLASMA)
            return "0x" + NextChars(LowerHexAlphabet, 40);
        }

        /// <summary>Generates a deterministic, format-accurate synthetic transaction hash for <paramref name="network"/>.</summary>
        public string NextTxHash(string network)
        {
            var cleanNet = PaymosPayloads.RequireTrimmedNonEmpty(network, nameof(network)).ToUpperInvariant();
            if (!PaymosCatalog.IsDepositNetwork(cleanNet))
            {
                throw new PaymosConfigurationException($"Unsupported Paymos deposit network: {cleanNet}.");
            }

            if (cleanNet is "TRC20" or "TON")
            {
                return NextChars(LowerHexAlphabet, 64);
            }

            if (cleanNet == "SOL")
            {
                var bytes = new byte[64];
                FillBytes(bytes);
                bytes[0] = (byte)(0x10 + (NextUInt64() % 0xF0UL));
                return Base58Encode(bytes);
            }

            if (cleanNet is "NEAR" or "SUI")
            {
                var bytes = new byte[32];
                FillBytes(bytes);
                bytes[0] = (byte)(0x10 + (NextUInt64() % 0xF0UL));
                return Base58Encode(bytes);
            }

            return "0x" + NextChars(LowerHexAlphabet, 64);
        }

        /// <summary>
        /// Builds a deterministic Sandbox (<c>is_test: true</c>) wire <see cref="PaymosInvoice"/> matching
        /// <c>InvoiceStatusContract</c>, exact signed <c>chain_id</c>, floored standard fee math,
        /// allowlisted Hosted Checkout <c>payment_url</c>, <c>completed_at</c>, and optional <c>paid_late_at</c>.
        /// </summary>
        public PaymosInvoice CreateSandboxInvoice(
            string status,
            string amount,
            string currency,
            string? network = null,
            string? paymentCurrency = null,
            string? invoiceId = null,
            string? projectId = null,
            string? externalOrderId = null,
            bool useShortCheckoutDomain = false,
            long createdAtSeconds = DefaultBaseTimestampSeconds,
            long? paidLateAtSeconds = null,
            IReadOnlyList<PaymosInvoiceProduct>? products = null)
        {
            var cleanStatus = PaymosPayloads.RequireTrimmedNonEmpty(status, nameof(status)).ToLowerInvariant();
            if (!PaymosCatalog.IsInvoiceStatus(cleanStatus))
            {
                throw new PaymosConfigurationException($"Unsupported Paymos invoice status: {cleanStatus}.");
            }

            var cleanCurrency = PaymosPayloads.RequireTrimmedNonEmpty(currency, nameof(currency)).ToUpperInvariant();
            var formattedAmount = PaymosPayloads.FormatInvoiceAmount(amount, cleanCurrency);
            var isFiatOrder = PaymosCatalog.IsFiatCurrency(cleanCurrency);

            if (isFiatOrder && !string.IsNullOrEmpty(network) && cleanStatus == "awaiting_client")
            {
                throw new PaymosConfigurationException(
                    "Fiat-denominated invoices in awaiting_client status must not lock a blockchain network.");
            }

            var resolvedInvoiceId = invoiceId is not null
                ? PaymosCheckoutUrls.ValidatePrefixedInvoiceId(invoiceId)
                : NextInvoiceId();
            var resolvedProjectId = projectId is not null
                ? PaymosCheckoutUrls.ValidateProjectId(projectId)
                : NextProjectId();
            var resolvedOrderId = externalOrderId is not null
                ? PaymosPayloads.ValidateExternalOrderId(externalOrderId, 128, "external_order_id", forbidWidgetPrefix: true)
                : NextExternalOrderId();

            if (paidLateAtSeconds.HasValue && !PaymosCatalog.CanMarkPaidLate(cleanStatus, hasPaymentTerms: true))
            {
                throw new PaymosConfigurationException(
                    "paid_late_at is only valid on terminal expired, underpaid, or cancelled invoices with payment terms.");
            }

            if (createdAtSeconds <= 0 || createdAtSeconds > PaymosCatalog.MaxUnixTimestamp - 1800L)
            {
                throw new PaymosConfigurationException(
                    $"createdAtSeconds must be between 1 and {PaymosCatalog.MaxUnixTimestamp - 1800L}.");
            }

            var hasPayment = (cleanStatus != "awaiting_client" && cleanStatus != "cancelled") || paidLateAtSeconds.HasValue;
            var isFinal = PaymosCatalog.IsTerminalInvoiceStatus(cleanStatus);
            var expiresAtValue = checked(createdAtSeconds + 1800L);
            if (paidLateAtSeconds.HasValue && paidLateAtSeconds.Value < expiresAtValue)
            {
                throw new PaymosConfigurationException("paid_late_at must be greater than or equal to expires_at.");
            }

            var updatedAt = cleanStatus is "expired" or "underpaid"
                ? expiresAtValue
                : createdAtSeconds + 30L;

            string? orderNetwork = null;
            PaymosInvoicePayment? payment = null;

            if (!isFiatOrder && !string.IsNullOrEmpty(network))
            {
                var cleanNet = PaymosPayloads.RequireTrimmedNonEmpty(network, nameof(network)).ToUpperInvariant();
                if (!PaymosCatalog.IsDepositNetwork(cleanNet))
                {
                    throw new PaymosConfigurationException($"Unsupported deposit network: {cleanNet}.");
                }
                if (!PaymosCatalog.IsAssetSupportedOnNetwork(cleanCurrency, cleanNet))
                {
                    throw new PaymosConfigurationException($"Asset {cleanCurrency} is not accepted on network {cleanNet}.");
                }
                orderNetwork = cleanNet;
            }

            if (hasPayment)
            {
                string resolvedPayNetwork;
                string resolvedPayCurrency;

                if (!string.IsNullOrEmpty(network))
                {
                    resolvedPayNetwork = PaymosPayloads.RequireTrimmedNonEmpty(network, nameof(network)).ToUpperInvariant();
                    if (!PaymosCatalog.IsDepositNetwork(resolvedPayNetwork))
                    {
                        throw new PaymosConfigurationException($"Unsupported Paymos deposit network: {resolvedPayNetwork}.");
                    }

                    resolvedPayCurrency = paymentCurrency is not null
                        ? PaymosPayloads.RequireTrimmedNonEmpty(paymentCurrency, nameof(paymentCurrency)).ToUpperInvariant()
                        : (isFiatOrder ? PaymosCatalog.GetTokensForNetwork(resolvedPayNetwork)[0] : cleanCurrency);
                }
                else
                {
                    resolvedPayCurrency = paymentCurrency is not null
                        ? PaymosPayloads.RequireTrimmedNonEmpty(paymentCurrency, nameof(paymentCurrency)).ToUpperInvariant()
                        : (isFiatOrder ? "USDT" : cleanCurrency);

                    if (!PaymosCatalog.IsCryptoCurrency(resolvedPayCurrency))
                    {
                        throw new PaymosConfigurationException(
                            "Payment currency must be one of the 4 stablecoins (USDT, USDC, USD1, DAI) or gold-backed XAUT.");
                    }

                    var supportedNets = PaymosCatalog.GetNetworksForCryptoAsset(resolvedPayCurrency, withdrawalOnly: false);
                    resolvedPayNetwork = supportedNets[0];
                }

                if (!PaymosCatalog.IsCryptoCurrency(resolvedPayCurrency))
                {
                    throw new PaymosConfigurationException(
                        "Payment currency must be one of the 4 stablecoins (USDT, USDC, USD1, DAI) or gold-backed XAUT.");
                }

                if (!PaymosCatalog.IsAssetSupportedOnNetwork(resolvedPayCurrency, resolvedPayNetwork))
                {
                    throw new PaymosConfigurationException(
                        $"Asset {resolvedPayCurrency} is not accepted on deposit network {resolvedPayNetwork}.");
                }

                var payScale = PaymosCatalog.CryptoMinorUnits[resolvedPayCurrency];
                var expectedMinor = !isFiatOrder && resolvedPayCurrency == cleanCurrency
                    ? DecimalStringToMinorUnits(formattedAmount, payScale)
                    : ConvertOrderToCryptoMinorUnits(formattedAmount, cleanCurrency, resolvedPayCurrency, payScale);

                var expectedStr = PaymosCatalog.FormatMinorDecimal(expectedMinor, payScale);
                var chainId = PaymosCatalog.GetChainId(resolvedPayNetwork)!.Value;
                var contractAddr = PaymosCatalog.GetTokenContractAddress(resolvedPayCurrency, resolvedPayNetwork);
                var depositAddr = NextNetworkAddress(resolvedPayNetwork);
                var exchangeRate = isFiatOrder ? (resolvedPayCurrency == "XAUT" ? "2650.00" : "1.00") : null;

                payment = BuildInvoicePayment(
                    status: cleanStatus,
                    currency: resolvedPayCurrency,
                    network: resolvedPayNetwork,
                    chainId: chainId,
                    contractAddress: contractAddr,
                    depositAddress: depositAddr,
                    expectedMinor: expectedMinor,
                    expectedStr: expectedStr,
                    payScale: payScale,
                    exchangeRate: exchangeRate,
                    createdAtSeconds: createdAtSeconds,
                    updatedAtSeconds: updatedAt);
            }

            long? expiresAt = expiresAtValue;
            long? completedAt = isFinal
                ? (cleanStatus is "expired" or "underpaid" ? Math.Max(updatedAt, expiresAtValue) : updatedAt)
                : null;
            if (completedAt.HasValue && completedAt.Value > updatedAt)
            {
                updatedAt = completedAt.Value;
            }
            if (paidLateAtSeconds.HasValue && paidLateAtSeconds.Value > updatedAt)
            {
                updatedAt = paidLateAtSeconds.Value;
            }

            var normalizedProducts = PaymosPayloads.ValidateAndNormalizeInvoiceProducts(products);
            var checkoutUrl = PaymosCheckoutUrls.BuildHostedCheckoutUrl(resolvedInvoiceId, useShortCheckoutDomain);

            return new PaymosInvoice
            {
                InvoiceId = resolvedInvoiceId,
                ProjectId = resolvedProjectId,
                Status = new PaymosInvoiceStatus(cleanStatus),
                IsFinal = isFinal,
                IsTest = true,
                PaymentUrl = checkoutUrl,
                Order = new PaymosInvoiceOrder
                {
                    ExternalId = resolvedOrderId,
                    Amount = formattedAmount,
                    Currency = cleanCurrency,
                    Network = orderNetwork,
                    Products = normalizedProducts,
                },
                Payment = payment,
                CreatedAt = createdAtSeconds,
                UpdatedAt = updatedAt,
                ExpiresAt = expiresAt,
                CompletedAt = completedAt,
                PaidLateAt = paidLateAtSeconds,
            };
        }

        /// <summary>
        /// Builds a deterministic Sandbox (<c>is_test: true</c>) wire <see cref="PaymosPaymentChannel"/>.
        /// Rejects deposit-only networks (<c>NEAR</c>, <c>SUI</c>) and strictly omits <c>address</c> and
        /// <c>minimum_deposit</c> whenever a network is in <c>"provisioning"</c> status.
        /// </summary>
        public PaymosPaymentChannel CreateSandboxPaymentChannel(
            string externalId,
            string status,
            IReadOnlyList<string> networks,
            decimal appliedFeePercent = PaymosCatalog.StandardProcessingFeePercent,
            byte customerFeePercent = 0,
            string? projectId = null,
            long createdAtSeconds = DefaultBaseTimestampSeconds)
        {
            var cleanStatus = PaymosPayloads.RequireTrimmedNonEmpty(status, nameof(status)).ToLowerInvariant();
            if (cleanStatus is not ("active" or "blocked" or "provisioning"))
            {
                throw new PaymosConfigurationException("Payment channel status must be active, blocked, or provisioning.");
            }

            if (appliedFeePercent is < 0m or > 100m)
            {
                throw new PaymosConfigurationException("applied_fee_percent must be between 0 and 100.");
            }

            if (customerFeePercent > 100)
            {
                throw new PaymosConfigurationException("customer_fee_percent must be between 0 and 100.");
            }

            if (networks is null || networks.Count == 0)
            {
                throw new PaymosConfigurationException("At least one Payment Channel network is required.");
            }

            var cleanExternalId = PaymosPayloads.ValidateExternalOrderId(externalId, 128, "external_id", forbidWidgetPrefix: false);
            var resolvedProjectId = projectId is not null
                ? PaymosCheckoutUrls.ValidateProjectId(projectId)
                : NextProjectId();

            var seen = new HashSet<string>(StringComparer.Ordinal);
            var netEntries = new List<PaymosPaymentChannelNetwork>(networks.Count);
            var allProvisioned = true;

            for (var i = 0; i < networks.Count; i++)
            {
                var netCode = PaymosPayloads.RequireTrimmedNonEmpty(networks[i], "networks[]").ToUpperInvariant();
                if (!PaymosCatalog.IsPaymentChannelNetwork(netCode))
                {
                    throw new PaymosConfigurationException(
                        $"Network {netCode} is not supported for Payment Channels (NEAR and SUI are deposit-only).");
                }

                if (!seen.Add(netCode))
                {
                    throw new PaymosConfigurationException($"Duplicate Payment Channel network: {netCode}.");
                }

                var netStatus = cleanStatus == "provisioning" ? "provisioning" : "active";
                if (netStatus == "provisioning")
                {
                    allProvisioned = false;
                }

                var acceptedTokens = PaymosCatalog.GetTokensForNetwork(netCode);
                var tokenEntries = new List<PaymosPaymentChannelToken>(acceptedTokens.Count);
                for (var t = 0; t < acceptedTokens.Count; t++)
                {
                    var sym = acceptedTokens[t];
                    tokenEntries.Add(new PaymosPaymentChannelToken
                    {
                        Symbol = sym,
                        MinimumDeposit = netStatus == "active"
                            ? (sym == "XAUT" ? "0.001000" : "1.00")
                            : null,
                    });
                }

                netEntries.Add(new PaymosPaymentChannelNetwork
                {
                    Network = netCode,
                    Status = netStatus,
                    Address = netStatus == "active" ? NextNetworkAddress(netCode) : null,
                    Tokens = Array.AsReadOnly(tokenEntries.ToArray()),
                });
            }

            return new PaymosPaymentChannel
            {
                Id = NextPaymentChannelId(),
                ProjectId = resolvedProjectId,
                ExternalId = cleanExternalId,
                Status = cleanStatus,
                IsAcceptingPayments = cleanStatus == "active",
                IsFullyProvisioned = allProvisioned,
                IsTest = true,
                AppliedFeePercent = appliedFeePercent,
                CustomerFeePercent = customerFeePercent,
                Networks = Array.AsReadOnly(netEntries.ToArray()),
                CreatedAt = createdAtSeconds,
                UpdatedAt = createdAtSeconds + 15L,
            };
        }

        /// <summary>
        /// Builds a deterministic Sandbox (<c>is_test: true</c>) server-calculated <see cref="PaymosRefund"/>
        /// supporting up to 18 decimal places and <c>external_order_id</c> up to 200 UTF-16 code units with no <c>wgt_</c> ban.
        /// </summary>
        public PaymosRefund CreateSandboxRefund(
            PaymosInvoice invoice,
            PaymosRefundMode mode,
            string externalOrderId,
            string? overrideAmount = null,
            long createdAtSeconds = DefaultBaseTimestampSeconds)
        {
            ArgumentNullException.ThrowIfNull(invoice);
            if (!invoice.IsTest)
            {
                throw new PaymosConfigurationException("Sandbox refunds can only be created for Sandbox (is_test: true) invoices.");
            }
            var cleanOrderId = PaymosPayloads.ValidateExternalOrderId(
                externalOrderId,
                200,
                "external_order_id",
                forbidWidgetPrefix: false);

            if (invoice.Payment is null)
            {
                throw new PaymosConfigurationException("Cannot create refund for an invoice without payment details.");
            }

            var currency = invoice.Payment.Currency;
            var network = invoice.Payment.Network;
            var amount = overrideAmount ?? (mode == PaymosRefundMode.Overpayment
                ? "1.00"
                : (invoice.Payment.Paid ?? invoice.Payment.Expected));

            if (!PaymosPayloads.IsValidPositiveDecimalAmount(amount))
            {
                throw new PaymosConfigurationException("Refund amount must be a positive decimal string (up to 18 decimal places).");
            }

            var senderAddr = NextNetworkAddress(network);
            return new PaymosRefund
            {
                Type = "refund",
                ProjectId = invoice.ProjectId,
                WithdrawalId = NextWithdrawalId(),
                InvoiceId = invoice.InvoiceId,
                Mode = mode,
                ExternalOrderId = cleanOrderId,
                Status = PaymosWithdrawalStatus.Created,
                IsFinal = false,
                IsTest = true,
                Amount = amount,
                Currency = currency,
                Network = network,
                DestinationAddress = senderAddr,
                FirstSender = senderAddr,
                CreatedAt = createdAtSeconds,
            };
        }

        /// <summary>
        /// Serializes an invoice event envelope (strictly excluding <c>order.products</c> per <c>contract.json</c>)
        /// and signs it with canonical <c>X-Webhook-Signature</c>.
        /// </summary>
        public PaymosSignedWebhookEnvelope BuildSignedInvoiceWebhook(
            string eventType,
            PaymosInvoice invoice,
            string signingSecret,
            long timestampSeconds,
            string? secondarySecret = null,
            string? eventId = null,
            int version = 1)
        {
            ArgumentNullException.ThrowIfNull(invoice);
            if (!invoice.IsTest)
            {
                throw new PaymosConfigurationException("Sandbox webhooks can only be built for Sandbox (is_test: true) invoices.");
            }
            if (!PaymosCatalog.IsWebhookEvent(eventType))
            {
                throw new PaymosConfigurationException($"Unsupported Paymos webhook event type: {eventType}.");
            }

            // contract.json: order.products is excluded from webhook payloads
            var webhookInvoice = invoice with
            {
                Order = invoice.Order with { Products = null },
            };

            var resolvedEventId = eventId ?? NextEventId();
            var envelopeObj = new
            {
                event_id = resolvedEventId,
                event_type = eventType,
                version,
                occurred_at = timestampSeconds,
                data = webhookInvoice,
            };

            var rawBody = JsonSerializer.Serialize(envelopeObj, PaymosPayloads.WireJsonOptions);
            var header = PaymosWebhookVerifier.BuildSignatureHeader(
                signingSecret,
                timestampSeconds,
                rawBody,
                secondarySecret);

            return new PaymosSignedWebhookEnvelope(
                EventId: resolvedEventId,
                EventType: eventType,
                Version: version,
                OccurredAt: timestampSeconds,
                TimestampSeconds: timestampSeconds,
                RawBody: rawBody,
                SignatureHeader: header,
                IsTest: webhookInvoice.IsTest);
        }

        internal PaymosInvoicePayment BuildInvoicePayment(
            string status,
            string currency,
            string network,
            long chainId,
            string? contractAddress,
            string depositAddress,
            long expectedMinor,
            string expectedStr,
            int payScale,
            string? exchangeRate,
            long createdAtSeconds,
            long updatedAtSeconds)
        {
            long? paidMinor = null;
            long? remainingMinor = null;
            string? transferStatus = null;

            switch (status)
            {
                case "paid":
                    paidMinor = expectedMinor;
                    remainingMinor = 0;
                    transferStatus = "confirmed";
                    break;
                case "paid_over":
                    var overDelta = Math.Max(1L, expectedMinor / 10L);
                    if (expectedMinor > long.MaxValue - overDelta)
                    {
                        throw new PaymosConfigurationException("Overpayment amount exceeds 64-bit integer minor-unit range.");
                    }
                    paidMinor = expectedMinor + overDelta;
                    remainingMinor = 0;
                    transferStatus = "confirmed";
                    break;
                case "underpaid":
                case "underpaid_waiting":
                    paidMinor = Math.Max(1L, expectedMinor / 2L);
                    remainingMinor = expectedMinor - paidMinor.Value;
                    transferStatus = "confirmed";
                    break;
                case "confirming":
                    transferStatus = "confirming";
                    break;
            }

            string? paidStr = null;
            string? remainingStr = null;
            string? feeStr = null;
            string? netStr = null;

            if (paidMinor.HasValue && remainingMinor.HasValue)
            {
                // Exact floored 1.0% standard incoming processing fee
                var feeMinor = paidMinor.Value / 100L;
                var netMinor = paidMinor.Value - feeMinor;
                paidStr = PaymosCatalog.FormatMinorDecimal(paidMinor.Value, payScale);
                remainingStr = PaymosCatalog.FormatMinorDecimal(remainingMinor.Value, payScale);
                feeStr = PaymosCatalog.FormatMinorDecimal(feeMinor, payScale);
                netStr = PaymosCatalog.FormatMinorDecimal(netMinor, payScale);
            }

            IReadOnlyList<PaymosTransfer>? transfers = null;
            if (transferStatus is not null)
            {
                var txHash = NextTxHash(network);
                var txAmountMinor = paidMinor ?? expectedMinor;
                var explorerBase = PaymosCatalog.GetExplorerTxBaseUrl(network);
                transfers = Array.AsReadOnly(new[]
                {
                    new PaymosTransfer
                    {
                        TxHash = txHash,
                        Amount = PaymosCatalog.FormatMinorDecimal(txAmountMinor, payScale),
                        Status = transferStatus,
                        CreatedAt = createdAtSeconds + 10L,
                        ConfirmedAt = transferStatus == "confirmed" ? updatedAtSeconds : null,
                        RequiredConfirmations = transferStatus == "confirming" ? 12 : null,
                        EstimatedConfirmationAt = transferStatus == "confirming" ? updatedAtSeconds + 60L : null,
                        ExplorerUrl = explorerBase is not null ? explorerBase + txHash : null,
                    },
                });
            }

            return new PaymosInvoicePayment
            {
                Currency = currency,
                Network = network,
                ChainId = chainId,
                ContractAddress = contractAddress,
                Expected = expectedStr,
                Address = depositAddress,
                ExchangeRate = exchangeRate,
                Paid = paidStr,
                Remaining = remainingStr,
                Fee = feeStr,
                Net = netStr,
                Transfers = transfers,
            };
        }

        internal static long DecimalStringToMinorUnits(string formatted, int scale)
        {
            var dotIdx = formatted.IndexOf('.');
            var intPart = dotIdx >= 0 ? formatted.Substring(0, dotIdx) : formatted;
            var fracPart = dotIdx >= 0 ? formatted.Substring(dotIdx + 1) : string.Empty;
            var paddedFrac = fracPart.Length < scale
                ? fracPart.PadRight(scale, '0')
                : fracPart.Substring(0, scale);
            var combined = intPart + paddedFrac;
            if (!BigInteger.TryParse(combined, NumberStyles.None, CultureInfo.InvariantCulture, out var bigVal)
                || bigVal <= 0
                || bigVal > long.MaxValue)
            {
                throw new PaymosConfigurationException("Amount exceeds supported 64-bit minor-unit precision range.");
            }

            return (long)bigVal;
        }

        internal static long ConvertOrderToCryptoMinorUnits(string formattedOrderAmount, string orderCurrency, string payCurrency, int payScale)
        {
            var orderScale = PaymosCatalog.GetCurrencyMinorUnits(orderCurrency) ?? 2;
            var orderMinor = new BigInteger(DecimalStringToMinorUnits(formattedOrderAmount, orderScale));
            BigInteger result;
            if (payCurrency == "XAUT")
            {
                // Deterministic 1 XAUT = 2650 USD reference conversion in exact BigInteger arithmetic
                var orderDivisor = BigInteger.Pow(10, orderScale) * 2650;
                var scaled = (orderMinor * 1_000_000) / orderDivisor;
                result = scaled < 100 ? new BigInteger(100) : scaled;
            }
            else if (payScale == orderScale)
            {
                result = orderMinor < 1 ? BigInteger.One : orderMinor;
            }
            else if (payScale > orderScale)
            {
                var factor = BigInteger.Pow(10, payScale - orderScale);
                result = orderMinor * factor;
                if (result < 1) result = BigInteger.One;
            }
            else
            {
                var divisor = BigInteger.Pow(10, orderScale - payScale);
                result = orderMinor / divisor;
                if (result < 1) result = BigInteger.One;
            }

            if (result > long.MaxValue)
            {
                throw new PaymosConfigurationException("Converted crypto amount exceeds supported 64-bit minor-unit precision range.");
            }

            return (long)result;
        }

        private ulong NextUInt64()
        {
            // SplitMix64 deterministic PRNG
            _state += 0x9E3779B97F4A7C15UL;
            var z = _state;
            z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9UL;
            z = (z ^ (z >> 27)) * 0x94D049BB133111EBUL;
            return z ^ (z >> 31);
        }

        private string NextChars(string alphabet, int count)
        {
            var sb = new StringBuilder(count);
            var mod = (ulong)alphabet.Length;
            for (var i = 0; i < count; i++)
            {
                sb.Append(alphabet[(int)(NextUInt64() % mod)]);
            }
            return sb.ToString();
        }

        private void FillBytes(Span<byte> dest)
        {
            var i = 0;
            while (i < dest.Length)
            {
                var val = NextUInt64();
                for (var b = 0; b < 8 && i < dest.Length; b++, i++)
                {
                    dest[i] = (byte)(val & 0xFF);
                    val >>= 8;
                }
            }
        }

        private static ushort ComputeCrc16Ccitt(ReadOnlySpan<byte> data)
        {
            ushort crc = 0;
            for (var i = 0; i < data.Length; i++)
            {
                crc ^= (ushort)(data[i] << 8);
                for (var bit = 0; bit < 8; bit++)
                {
                    crc = (crc & 0x8000) != 0
                        ? (ushort)((crc << 1) ^ 0x1021)
                        : (ushort)(crc << 1);
                }
            }
            return crc;
        }

        private static string Base58Encode(ReadOnlySpan<byte> bytes)
        {
            var leadingZeros = 0;
            while (leadingZeros < bytes.Length && bytes[leadingZeros] == 0)
            {
                leadingZeros++;
            }

            var num = new BigInteger(bytes, isUnsigned: true, isBigEndian: true);
            var sb = new StringBuilder();
            while (num > 0)
            {
                num = BigInteger.DivRem(num, 58, out var rem);
                sb.Append(Base58Alphabet[(int)rem]);
            }

            for (var i = 0; i < leadingZeros; i++)
            {
                sb.Append('1');
            }

            var arr = sb.ToString().ToCharArray();
            Array.Reverse(arr);
            return new string(arr);
        }
    }
}
