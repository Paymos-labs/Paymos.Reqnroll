using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Xunit;

namespace Paymos.Reqnroll.Tests
{
    public sealed class PaymosConformanceTests
    {
        private const string ExpectedContractSha256 =
            "d1f162106fe7583f1843b197f37bc652bc36513d619b1eafef6dc38f5a7bf975";

        private static readonly string FixturePath = Path.Combine(AppContext.BaseDirectory, "Fixtures", "contract.json");

        private static JsonDocument LoadContract()
        {
            Assert.True(File.Exists(FixturePath), $"Missing conformance fixture at {FixturePath}");
            return JsonDocument.Parse(File.ReadAllBytes(FixturePath));
        }

        [Fact]
        public void ContractFixture_Sha256MatchesByteForByte()
        {
            Assert.True(File.Exists(FixturePath), $"Missing conformance fixture at {FixturePath}");
            var bytes = Encoding.UTF8.GetBytes(File.ReadAllText(FixturePath, Encoding.UTF8).Replace("\r\n", "\n"));
            var actualHash = Convert.ToHexString(SHA256.HashData(bytes)).ToLowerInvariant();
            Assert.Equal(ExpectedContractSha256, actualHash);
        }

        [Fact]
        public void ContractFixture_BaseUrlAndSigningVectors_MatchAllThreeRequestVectors()
        {
            using var doc = LoadContract();
            var root = doc.RootElement;
            Assert.Equal(PaymosCatalog.ApiBaseUrl, root.GetProperty("base_url").GetString());

            var vectors = root.GetProperty("vectors");

            // Vector 1: post_signing
            var postVec = vectors.GetProperty("post_signing");
            var postSigned = PaymosSigner.SignRequest(
                apiKey: postVec.GetProperty("api_key").GetString()!,
                apiSecret: postVec.GetProperty("api_secret").GetString()!,
                timestampSeconds: postVec.GetProperty("timestamp").GetString()!,
                method: postVec.GetProperty("method").GetString()!,
                path: postVec.GetProperty("path").GetString()!,
                query: postVec.GetProperty("query").GetString(),
                body: postVec.GetProperty("body").GetString());

            Assert.Equal("e9eb495accbce2a0e95bbe079b9f9e42ccae20371c1516e3ed3036d2a787cf53", postSigned.BodyHash);
            Assert.Equal("AS+pbf8GlSGee9Oh5XhpasBpXB488AGEoqjDMx+dwak=", postSigned.Signature);
            Assert.Equal(
                "HMAC-SHA256 pk_test_key:AS+pbf8GlSGee9Oh5XhpasBpXB488AGEoqjDMx+dwak=",
                postSigned.Authorization);
            Assert.Equal(postVec.GetProperty("signature").GetString(), postSigned.Signature);
            Assert.Equal(postVec.GetProperty("authorization").GetString(), postSigned.Authorization);

            // Vector 2: post_empty_body_signing (empty body MUST hash to "", never sha256(""))
            var emptyVec = vectors.GetProperty("post_empty_body_signing");
            var emptySigned = PaymosSigner.SignRequest(
                apiKey: emptyVec.GetProperty("api_key").GetString()!,
                apiSecret: emptyVec.GetProperty("api_secret").GetString()!,
                timestampSeconds: emptyVec.GetProperty("timestamp").GetString()!,
                method: emptyVec.GetProperty("method").GetString()!,
                path: emptyVec.GetProperty("path").GetString()!,
                query: emptyVec.GetProperty("query").GetString(),
                body: emptyVec.GetProperty("body").GetString());

            Assert.Equal(string.Empty, emptySigned.BodyHash);
            Assert.Equal("3vOr/bIyVDPQWapX33E1H5tdzAseP+orHIX0q/HNuR8=", emptySigned.Signature);
            Assert.Equal(
                "HMAC-SHA256 pk_test_key:3vOr/bIyVDPQWapX33E1H5tdzAseP+orHIX0q/HNuR8=",
                emptySigned.Authorization);
            Assert.Equal(emptyVec.GetProperty("signature").GetString(), emptySigned.Signature);

            // Vector 3: get_query_signing (RFC 3986 encode-before-sort with repeated status keys)
            var getVec = vectors.GetProperty("get_query_signing");
            var canonicalQuery = PaymosSigner.CanonicalizeQuery(new[]
            {
                new KeyValuePair<string, string>("status", "paid_over"),
                new KeyValuePair<string, string>("project_id", "prj/a"),
                new KeyValuePair<string, string>("limit", "50"),
                new KeyValuePair<string, string>("status", "paid"),
            });
            Assert.Equal(getVec.GetProperty("query").GetString(), canonicalQuery);

            var getSigned = PaymosSigner.SignRequest(
                apiKey: getVec.GetProperty("api_key").GetString()!,
                apiSecret: getVec.GetProperty("api_secret").GetString()!,
                timestampSeconds: getVec.GetProperty("timestamp").GetString()!,
                method: getVec.GetProperty("method").GetString()!,
                path: getVec.GetProperty("path").GetString()!,
                query: canonicalQuery,
                body: getVec.GetProperty("body").GetString());

            Assert.Equal("O8M5GGSzzJAgj5w1jDViIWS4njJvohvnZi7+twuG+e0=", getSigned.Signature);
            Assert.Equal(getVec.GetProperty("signature").GetString(), getSigned.Signature);
        }

        [Fact]
        public void ContractFixture_PrimaryWebhookVector_AndAllSixteenTonWebhookVectors_Pass()
        {
            using var doc = LoadContract();
            var vectors = doc.RootElement.GetProperty("vectors");

            // Vector 4: Primary multi-v1 webhook vector
            var wh = vectors.GetProperty("webhook");
            var whSecret = wh.GetProperty("secret").GetString()!;
            var whNow = wh.GetProperty("now").GetInt64();
            var whTol = wh.GetProperty("tolerance_seconds").GetInt32();
            var whBody = wh.GetProperty("raw_body").GetString()!;
            var whHeader = wh.GetProperty("header").GetString()!;

            var computedSig = PaymosWebhookVerifier.SignPayload(whSecret, wh.GetProperty("timestamp").GetInt64(), whBody);
            Assert.Equal("8f62822925c2d12af1b822edcc1e9392ce064c20d003cbbc11f131485348005b", computedSig);
            Assert.Equal(wh.GetProperty("signature").GetString(), computedSig);

            var whResult = PaymosWebhookVerifier.VerifyDetailed(
                rawBody: whBody,
                signatureHeader: whHeader,
                secret: whSecret,
                toleranceSeconds: whTol,
                nowSeconds: whNow);

            Assert.True(whResult.Valid);
            Assert.Equal(1, whResult.MatchedIndex);
            Assert.Equal(2, whResult.SignatureCount);

            var parsedEvent = PaymosWebhookVerifier.ParseEvent(
                rawBody: whBody,
                signatureHeader: whHeader,
                secret: whSecret,
                toleranceSeconds: whTol,
                nowSeconds: whNow,
                requireKnownEventType: true);
            Assert.Equal("evt_123", parsedEvent.EventId);
            Assert.Equal("invoice.paid", parsedEvent.EventType);

            // Vectors 5..20: All 16 TON webhook vectors (raw, friendly, v1, v2 x invoice/withdrawal/refund/channel_deposit)
            var ton = vectors.GetProperty("ton_webhooks");
            var tonSecret = ton.GetProperty("secret").GetString()!;
            var tonNow = ton.GetProperty("now").GetInt64();
            var tonVectors = ton.GetProperty("vectors").EnumerateArray().ToList();
            Assert.Equal(16, tonVectors.Count);

            foreach (var vec in tonVectors)
            {
                var name = vec.GetProperty("name").GetString()!;
                var header = vec.GetProperty("header").GetString()!;
                var rawBody = vec.GetProperty("raw_body").GetString()!;

                var evt = PaymosWebhookVerifier.ParseEvent(
                    rawBody: rawBody,
                    signatureHeader: header,
                    secret: tonSecret,
                    toleranceSeconds: 300,
                    nowSeconds: tonNow,
                    requireKnownEventType: true);

                Assert.Equal(vec.GetProperty("event_id").GetString(), evt.EventId);
                Assert.Equal(vec.GetProperty("event_type").GetString(), evt.EventType);
                Assert.Equal(vec.GetProperty("version").GetInt32(), evt.Version);

                foreach (var expectation in vec.GetProperty("expect").EnumerateArray())
                {
                    var current = evt.Data;
                    foreach (var step in expectation.GetProperty("path").EnumerateArray())
                    {
                        var propName = step.GetString()!;
                        Assert.True(current.TryGetProperty(propName, out current), $"Missing path segment {propName} in {name}");
                    }

                    var expectedValue = expectation.GetProperty("value");
                    Assert.Equal(expectedValue.GetRawText(), current.GetRawText());
                }
            }
        }

        [Fact]
        public void ContractFixture_ProblemDetailsAndInvoiceAndRefundFixtures_Align()
        {
            using var doc = LoadContract();
            var vectors = doc.RootElement.GetProperty("vectors");

            // ProblemDetails flat
            var flatJson = vectors.GetProperty("problem_details").GetProperty("flat").GetRawText();
            var flat = PaymosProblemDetails.Parse(flatJson, expectedStatus: 409);
            Assert.NotNull(flat);
            Assert.Equal("about:blank", flat!.Type);
            Assert.Equal("Conflict", flat.Title);
            Assert.Equal(409, flat.Status);
            Assert.Equal("Conflict.", flat.Detail);
            Assert.Equal("conflict", flat.Code);
            Assert.Equal("client_request_id", flat.Field);
            Assert.Empty(flat.FieldErrors);

            // ProblemDetails multi
            var multiJson = vectors.GetProperty("problem_details").GetProperty("multi").GetRawText();
            var multi = PaymosProblemDetails.Parse(multiJson, expectedStatus: 400);
            Assert.NotNull(multi);
            Assert.Equal("Bad Request", multi!.Title);
            Assert.Equal(400, multi.Status);
            Assert.Equal("Validation failed.", multi.Detail);
            Assert.Equal("validation_failed", multi.Code);
            Assert.Null(multi.Field);
            var singleFieldError = Assert.Single(multi.FieldErrors);
            Assert.Equal("field_required", singleFieldError.Code);
            Assert.Equal("address", singleFieldError.Field);
            Assert.Equal("Required.", singleFieldError.Message);

            // Invoice product fixtures
            var invoices = vectors.GetProperty("invoices");
            foreach (var fixtureName in new[] { "create_single_product", "create_multi_product", "legacy_without_products", "null_products" })
            {
                var respJson = invoices.GetProperty(fixtureName).GetProperty("response").GetRawText();
                var invoice = JsonSerializer.Deserialize<PaymosInvoice>(respJson, PaymosPayloads.WireJsonOptions);
                Assert.NotNull(invoice);
                Assert.True(PaymosCheckoutUrls.IsValidHostedCheckoutUrl(invoice!.PaymentUrl, invoice.InvoiceId));
            }

            // Refund wire fixture serialization
            var refundCreate = PaymosPayloads.SerializeCreateRefundPayload(
                new PaymosCreateRefundRequest("inv_74BPZFhr9qy9Uz2fbRkdJX", PaymosRefundMode.Full, "refund-order-1"));
            using var refundDoc = JsonDocument.Parse(refundCreate);
            Assert.Equal("inv_74BPZFhr9qy9Uz2fbRkdJX", refundDoc.RootElement.GetProperty("invoice_id").GetString());
            Assert.Equal("full", refundDoc.RootElement.GetProperty("mode").GetString());
            Assert.Equal("refund-order-1", refundDoc.RootElement.GetProperty("external_order_id").GetString());
        }
    }
}
