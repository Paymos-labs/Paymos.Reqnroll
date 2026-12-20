using System;
using System.Collections.Generic;
using System.Text.Json;
using Xunit;

namespace Paymos.Reqnroll.Tests
{
    public sealed class PaymosCatalogAndWireContractTests
    {
        [Fact]
        public void Catalog_EnforcesExactAssetNetworkFiatAndChainIdInvariants()
        {
            // 4 stablecoins (2dp) strictly separate from gold-backed XAUT (6dp)
            Assert.Equal(4, PaymosCatalog.Stablecoins.Count);
            Assert.Equal(new[] { "USDT", "USDC", "USD1", "DAI" }, PaymosCatalog.Stablecoins);
            const string goldAsset = "XAUT";
            Assert.Equal(new[] { goldAsset }, PaymosCatalog.GoldBackedAssets);
            Assert.False(PaymosCatalog.IsStablecoin(goldAsset));
            Assert.True(PaymosCatalog.IsGoldBackedAsset(goldAsset));
            Assert.Equal("gold_backed", PaymosCatalog.GetAssetKind(goldAsset));
            Assert.Equal(6, PaymosCatalog.GetCurrencyMinorUnits(goldAsset));
            foreach (var sc in PaymosCatalog.Stablecoins)
            {
                Assert.True(PaymosCatalog.IsStablecoin(sc));
                Assert.Equal(2, PaymosCatalog.GetCurrencyMinorUnits(sc));
            }

            // Exact 45 ISO 4217 fiats (4x0dp, 2x3dp, 39x2dp)
            Assert.Equal(45, PaymosCatalog.FiatCurrencies.Count);
            Assert.Equal(50, PaymosCatalog.SupportedCurrencies.Count);
            foreach (var zeroDp in new[] { "CLP", "JPY", "KRW", "VND" })
            {
                Assert.Equal(0, PaymosCatalog.GetCurrencyMinorUnits(zeroDp));
            }
            foreach (var threeDp in new[] { "BHD", "KWD" })
            {
                Assert.Equal(3, PaymosCatalog.GetCurrencyMinorUnits(threeDp));
            }

            // 13 deposit networks vs 11 withdrawal / Payment Channel networks (NEAR & SUI deposit-only)
            Assert.Equal(13, PaymosCatalog.DepositNetworks.Count);
            Assert.Equal(11, PaymosCatalog.WithdrawalNetworks.Count);
            Assert.Equal(11, PaymosCatalog.PaymentChannelNetworks.Count);
            Assert.True(PaymosCatalog.IsDepositNetwork("NEAR"));
            Assert.True(PaymosCatalog.IsDepositNetwork("SUI"));
            Assert.True(PaymosCatalog.IsDepositOnlyNetwork("NEAR"));
            Assert.True(PaymosCatalog.IsDepositOnlyNetwork("SUI"));
            Assert.False(PaymosCatalog.IsWithdrawalNetwork("NEAR"));
            Assert.False(PaymosCatalog.IsWithdrawalNetwork("SUI"));
            Assert.False(PaymosCatalog.IsPaymentChannelNetwork("NEAR"));
            Assert.False(PaymosCatalog.IsPaymentChannelNetwork("SUI"));

            // Signed negative chain IDs + EVM/Tron IDs
            Assert.Equal(-239L, PaymosCatalog.GetChainId("TON"));
            Assert.Equal(-3L, PaymosCatalog.GetChainId("TON_TESTNET"));
            Assert.Equal(-2L, PaymosCatalog.GetChainId("SOL"));
            Assert.Equal(-15L, PaymosCatalog.GetChainId("NEAR"));
            Assert.Equal(-21L, PaymosCatalog.GetChainId("SUI"));
            Assert.Equal(728126428L, PaymosCatalog.GetChainId("TRC20"));
            Assert.Equal(1L, PaymosCatalog.GetChainId("ERC20"));
            Assert.Equal(56L, PaymosCatalog.GetChainId("BEP20"));
            Assert.Equal(137L, PaymosCatalog.GetChainId("POLYGON"));
            Assert.Equal(42161L, PaymosCatalog.GetChainId("ARBITRUM"));
            Assert.Equal(10L, PaymosCatalog.GetChainId("OPTIMISM"));
            Assert.Equal(8453L, PaymosCatalog.GetChainId("BASE"));
            Assert.Equal(43114L, PaymosCatalog.GetChainId("AVAX"));
            Assert.Equal(9745L, PaymosCatalog.GetChainId("PLASMA"));

            // 9 InvoiceStatus + 18 webhook events
            Assert.Equal(9, PaymosCatalog.InvoiceStatuses.Count);
            Assert.Equal(18, PaymosCatalog.WebhookEvents.Count);
        }

        [Fact]
        public void InvoiceTransitionMatrix_MatchesExactInvoiceDomainRules()
        {
            // awaiting_client -> awaiting_payment | expired | cancelled only
            Assert.True(PaymosCatalog.CanTransitionInvoiceStatus("awaiting_client", "awaiting_payment"));
            Assert.True(PaymosCatalog.CanTransitionInvoiceStatus("awaiting_client", "expired"));
            Assert.True(PaymosCatalog.CanTransitionInvoiceStatus("awaiting_client", "cancelled"));
            Assert.False(PaymosCatalog.CanTransitionInvoiceStatus("awaiting_client", "paid"));
            Assert.False(PaymosCatalog.CanTransitionInvoiceStatus("awaiting_client", "confirming"));

            // Once confirmed (awaiting_payment/confirming/underpaid_waiting), cancel is forbidden
            Assert.False(PaymosCatalog.CanTransitionInvoiceStatus("awaiting_payment", "cancelled"));
            Assert.False(PaymosCatalog.CanTransitionInvoiceStatus("confirming", "cancelled"));
            Assert.False(PaymosCatalog.CanTransitionInvoiceStatus("underpaid_waiting", "cancelled"));
            Assert.True(PaymosCatalog.CanTransitionInvoiceStatus("awaiting_payment", "confirming"));
            Assert.True(PaymosCatalog.CanTransitionInvoiceStatus("confirming", "underpaid_waiting"));
            Assert.True(PaymosCatalog.CanTransitionInvoiceStatus("underpaid_waiting", "confirming"));
            Assert.True(PaymosCatalog.CanTransitionInvoiceStatus("confirming", "paid"));
            Assert.True(PaymosCatalog.CanTransitionInvoiceStatus("confirming", "paid_over"));

            // Terminal statuses permit self-transition only
            foreach (var terminal in PaymosCatalog.TerminalInvoiceStatuses)
            {
                Assert.True(PaymosCatalog.CanTransitionInvoiceStatus(terminal, terminal));
                foreach (var other in PaymosCatalog.InvoiceStatuses)
                {
                    if (other != terminal)
                    {
                        Assert.False(PaymosCatalog.CanTransitionInvoiceStatus(terminal, other));
                    }
                }
            }

            // paid_late requires expired/underpaid/cancelled + payment terms
            Assert.True(PaymosCatalog.CanMarkPaidLate("expired", hasPaymentTerms: true));
            Assert.True(PaymosCatalog.CanMarkPaidLate("underpaid", hasPaymentTerms: true));
            Assert.True(PaymosCatalog.CanMarkPaidLate("cancelled", hasPaymentTerms: true));
            Assert.False(PaymosCatalog.CanMarkPaidLate("expired", hasPaymentTerms: false));
            Assert.False(PaymosCatalog.CanMarkPaidLate("paid", hasPaymentTerms: true));
        }

        [Fact]
        public void WirePayloads_EnforceInvoiceCancelPaymentChannelAndRefundRules()
        {
            // POST /v1/invoices: fiat + network rejected, wgt_ external_order_id rejected, 128 UTF-16 max
            Assert.Throws<PaymosConfigurationException>(() => PaymosPayloads.SerializeCreateInvoicePayload(
                new PaymosCreateInvoiceRequest
                {
                    ProjectId = "prj_1234",
                    Amount = "25.00",
                    Currency = "USD",
                    Network = "TRC20",
                    ExternalOrderId = "ord-1",
                }));

            Assert.Throws<PaymosConfigurationException>(() => PaymosPayloads.SerializeCreateInvoicePayload(
                new PaymosCreateInvoiceRequest
                {
                    ProjectId = "prj_1234",
                    Amount = "25.00",
                    Currency = "USD",
                    ExternalOrderId = "wgt_forbidden",
                }));

            Assert.Throws<PaymosConfigurationException>(() => PaymosPayloads.SerializeCreateInvoicePayload(
                new PaymosCreateInvoiceRequest
                {
                    ProjectId = "prj_1234",
                    Amount = "25.00",
                    Currency = "USD",
                    ExternalOrderId = new string('a', 129),
                }));

            // POST /v1/invoices/{id}/cancel: 1..500 UTF-16 code units (250 emojis = 500 UTF-16 OK; 251 emojis = 502 UTF-16 REJECT)
            var emoji = "\U0001F600"; // 2 UTF-16 code units
            var valid500Utf16 = string.Concat(System.Linq.Enumerable.Repeat(emoji, 250));
            Assert.Equal(500, valid500Utf16.Length);
            var cancelJson = PaymosPayloads.SerializeCancelReasonPayload(valid500Utf16);
            using (var doc = JsonDocument.Parse(cancelJson))
            {
                Assert.Equal(valid500Utf16, doc.RootElement.GetProperty("reason").GetString());
            }

            var invalid502Utf16 = string.Concat(System.Linq.Enumerable.Repeat(emoji, 251));
            Assert.Equal(502, invalid502Utf16.Length);
            Assert.Throws<PaymosConfigurationException>(() => PaymosPayloads.SerializeCancelReasonPayload(invalid502Utf16));

            // POST /v1/payment-channels: strictly {project_id, external_id} ONLY; provisioning omits address & minimum_deposit; numeric applied_fee_percent
            var pcReqJson = PaymosPayloads.SerializeCreatePaymentChannelPayload(
                new PaymosCreatePaymentChannelRequest("prj_abc", "cust-42"));
            using (var pcDoc = JsonDocument.Parse(pcReqJson))
            {
                var props = new List<string>();
                foreach (var p in pcDoc.RootElement.EnumerateObject()) props.Add(p.Name);
                Assert.Equal(new[] { "project_id", "external_id" }, props);
            }

            var fixtures = new PaymosDeterministicFixtures(42UL);
            var provChannel = fixtures.CreateSandboxPaymentChannel(
                externalId: "cust-prov",
                status: "provisioning",
                networks: new[] { "TRC20", "TON" },
                appliedFeePercent: 0.5m);
            var provJson = JsonSerializer.Serialize(provChannel, PaymosPayloads.WireJsonOptions);
            using (var doc = JsonDocument.Parse(provJson))
            {
                Assert.Equal(JsonValueKind.Number, doc.RootElement.GetProperty("applied_fee_percent").ValueKind);
                Assert.Equal(0.5m, doc.RootElement.GetProperty("applied_fee_percent").GetDecimal());
                foreach (var net in doc.RootElement.GetProperty("networks").EnumerateArray())
                {
                    Assert.Equal("provisioning", net.GetProperty("status").GetString());
                    Assert.False(net.TryGetProperty("address", out _));
                    foreach (var tok in net.GetProperty("tokens").EnumerateArray())
                    {
                        Assert.False(tok.TryGetProperty("minimum_deposit", out _));
                    }
                }
            }

            // Deposit-only NEAR / SUI rejected for Payment Channels
            Assert.Throws<PaymosConfigurationException>(() => fixtures.CreateSandboxPaymentChannel("cust-bad", "active", new[] { "NEAR" }));
            Assert.Throws<PaymosConfigurationException>(() => fixtures.CreateSandboxPaymentChannel("cust-bad", "active", new[] { "SUI" }));

            // POST /v1/refunds: external_order_id 1..200 UTF-16, NO wgt_ ban, 18dp amounts allowed
            var longRefundOrderId = "wgt_" + new string('r', 196);
            Assert.Equal(200, longRefundOrderId.Length);
            var refundReqJson = PaymosPayloads.SerializeCreateRefundPayload(
                new PaymosCreateRefundRequest("inv_74BPZFhr9qy9Uz2fbRkdJX", PaymosRefundMode.Overpayment, longRefundOrderId));
            using (var rDoc = JsonDocument.Parse(refundReqJson))
            {
                Assert.Equal(longRefundOrderId, rDoc.RootElement.GetProperty("external_order_id").GetString());
            }

            Assert.Throws<PaymosConfigurationException>(() => PaymosPayloads.SerializeCreateRefundPayload(
                new PaymosCreateRefundRequest("inv_74BPZFhr9qy9Uz2fbRkdJX", PaymosRefundMode.Full, new string('r', 201))));

            var inv = fixtures.CreateSandboxInvoice("paid", "10.00", "DAI", "ERC20");
            var refund18dp = fixtures.CreateSandboxRefund(inv, PaymosRefundMode.Full, longRefundOrderId, "1.123456789012345678");
            Assert.Equal("1.123456789012345678", refund18dp.Amount);
            Assert.True(refund18dp.IsTest);
        }

        [Fact]
        public void HostedCheckoutUrl_EnforcesAllowlistAndInvoiceIdBinding()
        {
            Assert.True(PaymosCheckoutUrls.IsValidHostedCheckoutUrl("https://checkout.paymos.io/invoice/inv_abc123", "inv_abc123"));
            Assert.True(PaymosCheckoutUrls.IsValidHostedCheckoutUrl("https://pay.paymos.io/i/inv_abc123", "inv_abc123"));
            Assert.False(PaymosCheckoutUrls.IsValidHostedCheckoutUrl("https://checkout.paymos.io/invoice/inv_other", "inv_abc123"));
            Assert.False(PaymosCheckoutUrls.IsValidHostedCheckoutUrl("https://" + "paymos.io/i/inv_abc123", "inv_abc123"));
            Assert.False(PaymosCheckoutUrls.IsValidHostedCheckoutUrl("http://checkout.paymos.io/invoice/inv_abc123", "inv_abc123"));
            Assert.False(PaymosCheckoutUrls.IsValidHostedCheckoutUrl("https://checkout.paymos.io/invoice/inv_abc123?next=evil", "inv_abc123"));
            Assert.False(PaymosCheckoutUrls.IsValidHostedCheckoutUrl("https://checkout.paymos.io/invoice/pk_test_leak", null));
        }
    }
}
