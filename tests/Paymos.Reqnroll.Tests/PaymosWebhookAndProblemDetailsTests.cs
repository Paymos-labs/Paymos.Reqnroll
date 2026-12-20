using System;
using System.Collections.Generic;
using System.Text;
using Xunit;

namespace Paymos.Reqnroll.Tests
{
    public sealed class PaymosWebhookAndProblemDetailsTests
    {
        [Fact]
        public void WebhookDeduplicator_PartitionsByIsTestFlag()
        {
            var dedup = new PaymosWebhookDeduplicator();
            Assert.True(dedup.TryAcquire("evt_shared_01", isTest: true));
            Assert.False(dedup.TryAcquire("evt_shared_01", isTest: true));

            // Same event_id in live partition MUST NOT collide with sandbox partition!
            Assert.True(dedup.TryAcquire("evt_shared_01", isTest: false));
            Assert.False(dedup.TryAcquire("evt_shared_01", isTest: false));
            Assert.Equal(2, dedup.Count);

            dedup.Release("evt_shared_01", isTest: true);
            Assert.False(dedup.Contains("evt_shared_01", isTest: true));
            Assert.True(dedup.Contains("evt_shared_01", isTest: false));
        }

        [Fact]
        public void WebhookVerifier_RejectsLegacyAliasesDuplicateHeadersDuplicateJsonKeysAndDeepNesting()
        {
            var secret = PaymosDeterministicFixtures.CreateSandboxWebhookSecret(99UL);
            var body = "{\"event_id\":\"evt_1\",\"event_type\":\"invoice.paid\",\"version\":1,\"occurred_at\":1700000000,\"data\":{\"invoice_id\":\"inv_1\",\"is_test\":true}}";
            var header = PaymosWebhookVerifier.BuildSignatureHeader(secret, 1700000000L, body);

            // Reject non-canonical legacy header aliases
            var legacyName = string.Join("-", "X", "Paymos", "Signature");
            var legacyRes = PaymosWebhookVerifier.VerifyFromHeaders(
                Encoding.UTF8.GetBytes(body),
                new[] { new KeyValuePair<string, string>(legacyName, header) },
                secret,
                nowSeconds: 1700000000L);
            Assert.False(legacyRes.Valid);
            Assert.Equal("forbidden_legacy_header", legacyRes.Reason);

            // Reject duplicate X-Webhook-Signature headers
            var dupRes = PaymosWebhookVerifier.VerifyFromHeaders(
                Encoding.UTF8.GetBytes(body),
                new[]
                {
                    new KeyValuePair<string, string>(PaymosCatalog.WebhookSignatureHeader, header),
                    new KeyValuePair<string, string>(PaymosCatalog.WebhookSignatureHeader, header),
                },
                secret,
                nowSeconds: 1700000000L);
            Assert.False(dupRes.Valid);
            Assert.Equal("duplicate_header", dupRes.Reason);

            // Reject duplicate JSON object keys
            var dupJsonBody = "{\"event_id\":\"evt_1\",\"event_id\":\"evt_2\",\"event_type\":\"invoice.paid\",\"version\":1,\"occurred_at\":1700000000,\"data\":{\"invoice_id\":\"inv_1\"}}";
            var dupJsonHeader = PaymosWebhookVerifier.BuildSignatureHeader(secret, 1700000000L, dupJsonBody);
            var dupEx = Assert.Throws<PaymosWebhookPayloadException>(() =>
                PaymosWebhookVerifier.ParseEvent(dupJsonBody, dupJsonHeader, secret, nowSeconds: 1700000000L));
            Assert.Equal("invalid_json", dupEx.Reason);

            // Reject depth > 32
            var deepBody = "{\"event_id\":\"evt_deep\",\"event_type\":\"invoice.paid\",\"version\":1,\"occurred_at\":1700000000,\"data\":{\"x\":"
                + new string('[', 34) + "1" + new string(']', 34) + "}}";
            var deepHeader = PaymosWebhookVerifier.BuildSignatureHeader(secret, 1700000000L, deepBody);
            var deepEx = Assert.Throws<PaymosWebhookPayloadException>(() =>
                PaymosWebhookVerifier.ParseEvent(deepBody, deepHeader, secret, nowSeconds: 1700000000L));
            Assert.Equal("invalid_json", deepEx.Reason);
        }

        [Fact]
        public void ProblemDetails_EnforcesHeadersRedactionStrictParsingAndWwwAuthenticatePolicy()
        {
            var secret = PaymosDeterministicFixtures.CreateSandboxWebhookSecret(123UL);
            var prob = PaymosProblemDetails.Build(
                status: 400,
                code: "validation_failed",
                detail: $"Rejected token {secret}",
                field: "signature",
                fieldErrors: new[] { new PaymosFieldError("invalid_format", $"Bad {secret}", "signature", new[] { secret }) },
                secrets: new[] { secret });

            Assert.DoesNotContain(secret, prob.Detail, StringComparison.Ordinal);
            Assert.DoesNotContain(secret, prob.ToJson(), StringComparison.Ordinal);
            Assert.Equal("https://paymos.io/docs/errors/codes#validation_failed", prob.Type);

            // Security headers & case-insensitive deduplication & non-canonical WWW-Authenticate stripping
            var hdrs401 = PaymosProblemDetails.CreateResponseHeaders(
                new Dictionary<string, string>
                {
                    ["allow"] = "GET",
                    ["Allow"] = "POST",
                    ["Authorization"] = "secret-header-val",
                    ["www-authenticate"] = "Basic realm=\"Evil\"",
                    ["WWW-Authenticate"] = PaymosProblemDetails.CanonicalWwwAuthenticate,
                },
                httpStatus: 401);
            Assert.Equal(PaymosCatalog.ProblemContentType, hdrs401["Content-Type"]);
            Assert.Equal("nosniff", hdrs401["X-Content-Type-Options"]);
            Assert.Equal("no-store", hdrs401["Cache-Control"]);
            Assert.Equal("POST", hdrs401["Allow"]);
            Assert.Equal(PaymosProblemDetails.CanonicalWwwAuthenticate, hdrs401["WWW-Authenticate"]);
            Assert.False(hdrs401.ContainsKey("Authorization"));

            // Non-401 must strip WWW-Authenticate
            var hdrs400 = PaymosProblemDetails.CreateResponseHeaders(
                new Dictionary<string, string>
                {
                    ["WWW-Authenticate"] = PaymosProblemDetails.CanonicalWwwAuthenticate,
                },
                httpStatus: 400);
            Assert.False(hdrs400.ContainsKey("WWW-Authenticate"));

            // Strict parser rejects duplicate keys, invalid type URI, >50 field errors
            Assert.Null(PaymosProblemDetails.Parse("{\"status\":400,\"code\":\"a\",\"code\":\"b\",\"detail\":\"x\"}", 400));
            Assert.Null(PaymosProblemDetails.Parse("{\"type\":\"https://evil.example/err\",\"status\":400,\"detail\":\"x\"}", 400));
            var fallback = PaymosProblemDetails.ParseOrFallback(502, $"<html>bad gateway {secret}</html>", new[] { secret });
            Assert.Equal(502, fallback.Status);
            Assert.DoesNotContain(secret, fallback.Detail, StringComparison.Ordinal);
        }
    }
}
