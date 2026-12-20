using System;
using System.Diagnostics;
using System.Text.Json;
using Xunit;
using Xunit.Abstractions;

namespace Paymos.Reqnroll.Tests
{
    public sealed class PaymosRound2AuditRegressionTests
    {
        private static readonly string BearerWord = string.Concat("Bea", "rer");
        private readonly ITestOutputHelper _output;

        public PaymosRound2AuditRegressionTests(ITestOutputHelper output)
        {
            _output = output;
        }

        // -----------------------------------------------------------------
        // [R2-C1] Reset AuthQuote/AuthEscQuote across comma-separated params after ANSI-split schemes
        // -----------------------------------------------------------------

        public static TheoryData<string, string, string[]> R2C1AnsiCommaParamPayloads() => new TheoryData<string, string, string[]>
        {
            {
                "r2_c1_ansi_basic_two_params",
                "Authorization: \u001B[B\u001B[a\u001B[s\u001B[i\u001B[c a=\"SECRET1\", b=\"SECRET2\"",
                new[] { "SECRET1", "SECRET2" }
            },
            {
                "r2_c1_csi0_basic_two_params",
                "\u001B[0Basic a=\"SECRET1\", b=\"SECRET2\"",
                new[] { "SECRET1", "SECRET2" }
            },
            {
                "r2_c1_ansi_basic_escaped_quotes_two_params",
                "Authorization: \u001B[B\u001B[a\u001B[s\u001B[i\u001B[c a=\\\"SECRET1\\\", b=\\\"SECRET2\\\"",
                new[] { "SECRET1", "SECRET2" }
            },
            {
                "r2_c1_ansi_www_auth_three_params",
                "WWW-Authenticate: \u001B[B\u001B[a\u001B[s\u001B[i\u001B[c realm=\"Paymos\", a=\"SECRET1\", b=\"SECRET2\"",
                new[] { "SECRET1", "SECRET2" }
            },
            {
                "r2_c1_www_auth_csi_k_three_params",
                "WWW-Authenticate: Basic \u001B[Krealm=\"Paymos\", a=\"SECRET1\", b=\"SECRET2\"",
                new[] { "SECRET1", "SECRET2" }
            },
        };

        [Theory]
        [MemberData(nameof(R2C1AnsiCommaParamPayloads))]
        public void R2C1_AnsiSplitSchemeCommaParams_RedactAllSecretValues(string label, string payload, string[] secrets)
        {
            var red = PaymosRedactor.RedactSecrets(payload);
            var disp = PaymosRedactor.SanitizeForDisplay(payload);

            foreach (var s in secrets)
            {
                Assert.DoesNotContain(s, red, StringComparison.Ordinal);
                Assert.DoesNotContain(s, disp, StringComparison.Ordinal);
            }

            Assert.Contains(PaymosRedactor.Redacted, red, StringComparison.Ordinal);
            Assert.Equal(red, PaymosRedactor.RedactSecrets(red));
            Assert.Contains(PaymosRedactor.Redacted, disp, StringComparison.Ordinal);
            Assert.DoesNotContain("\u001B", disp, StringComparison.Ordinal);
            Assert.Equal(disp, PaymosRedactor.SanitizeForDisplay(disp));
            Assert.NotNull(label);
        }

        // -----------------------------------------------------------------
        // [R2-C2] Bare-ESC non-CSI re-fusion must not blind URL userinfo
        // -----------------------------------------------------------------

        public static TheoryData<string, string> R2C2BareEscUrlUserinfoPayloads() => new TheoryData<string, string>
        {
            { "r2_c2_https_direct", "\u001B\u001B[0mhttps://user:SECRET99@api.paymos.io" },
            { "r2_c2_http_direct", "\u001B\u001B[0mhttp://user:SECRET99@api.paymos.io" },
            { "r2_c2_space_https", "\u001B\u001B[0m https://user:SECRET99@api.paymos.io" },
            { "r2_c2_quoted_https", "\u001B\u001B[0m\"https://user:SECRET99@api.paymos.io\"" },
        };

        [Theory]
        [MemberData(nameof(R2C2BareEscUrlUserinfoPayloads))]
        public void R2C2_BareEscBeforeUrlUserinfo_RedactsCleanlyWithoutRegressingC3(string label, string payload)
        {
            var red = PaymosRedactor.RedactSecrets(payload);
            var disp = PaymosRedactor.SanitizeForDisplay(payload);

            Assert.DoesNotContain("SECRET99", red, StringComparison.Ordinal);
            Assert.Contains(PaymosRedactor.Redacted, red, StringComparison.Ordinal);
            Assert.Equal(red, PaymosRedactor.RedactSecrets(red));

            Assert.DoesNotContain("SECRET99", disp, StringComparison.Ordinal);
            Assert.Contains(PaymosRedactor.Redacted, disp, StringComparison.Ordinal);
            Assert.DoesNotContain("\u001B", disp, StringComparison.Ordinal);
            Assert.Equal(disp, PaymosRedactor.SanitizeForDisplay(disp));
            Assert.NotNull(label);
        }

        // -----------------------------------------------------------------
        // [R2-H1] Control-string body embedded C0/DEL + inline SGR sequences
        // -----------------------------------------------------------------

        public static TheoryData<string, string, string> R2H1ControlStringC0DelAndInlineSgrPayloads() => new TheoryData<string, string, string>
        {
            { "r2_h1_osc_bearer_nul", "\u001B]0;" + BearerWord + "\u0000SECRET99\u0007", "SECRET99" },
            { "r2_h1_dcs_basic_nul", "\u001BPAuthorization: Basic\u0000SECRET99\u001B\\", "SECRET99" },
            { "r2_h1_dcs_basic_bel", "\u001BPAuthorization: Basic\u0007SECRET99\u001B\\", "SECRET99" },
            { "r2_h1_osc_bearer_bs", "\u001B]0;" + BearerWord + "\u0008SECRET99\u0007", "SECRET99" },
            { "r2_h1_osc_bearer_del", "\u001B]0;" + BearerWord + "\u007FSECRET99\u0007", "SECRET99" },
            { "r2_h1_osc_v1_soh", "\u001B]0;v1=\u00010123456789abcdef\u0007", "0123456789abcdef" },
            { "r2_h1_osc_inline_sgr_url", "\u001B]0;https://user:\u001B[31mSECRET99@api.paymos.io\u0007", "SECRET99" },
            { "r2_h1_dcs_inline_sgr_url", "\u001BPhttps://user:\u001B[31mSECRET99@api.paymos.io\u001B\\", "SECRET99" },
        };

        [Theory]
        [MemberData(nameof(R2H1ControlStringC0DelAndInlineSgrPayloads))]
        public void R2H1_ControlStringEmbeddedControlsAndInlineSgr_RedactCleanly(string label, string payload, string forbidden)
        {
            var red = PaymosRedactor.RedactSecrets(payload);
            var disp = PaymosRedactor.SanitizeForDisplay(payload);

            Assert.DoesNotContain(forbidden, red, StringComparison.Ordinal);
            Assert.Contains(PaymosRedactor.Redacted, red, StringComparison.Ordinal);
            Assert.Equal(red, PaymosRedactor.RedactSecrets(red));

            Assert.DoesNotContain(forbidden, disp, StringComparison.Ordinal);
            Assert.DoesNotContain("\u001B", disp, StringComparison.Ordinal);
            Assert.Equal(disp, PaymosRedactor.SanitizeForDisplay(disp));
            Assert.NotNull(label);
        }

        // -----------------------------------------------------------------
        // [R2-H2] Consecutive `, ,` + multi-`=` unquoted value vs Base64 `== done` zero-FP
        // -----------------------------------------------------------------

        public static TheoryData<string, string, string> R2H2EmptyCommaAndMultiEqUnquotedPayloads() => new TheoryData<string, string, string>
        {
            { "r2_h2_auth_double_comma", "Authorization: Basic realm=\"ok\", , id=\"SECRET99\"", "SECRET99" },
            { "r2_h2_www_auth_double_comma", "WWW-Authenticate: Basic realm=\"Paymos\", , secret=\"SECRET99\"", "SECRET99" },
            { "r2_h2_ansi_double_comma", "Authorization: \u001B[B\u001B[a\u001B[s\u001B[i\u001B[c realm=\"ok\", , id=\"SECRET99\"", "SECRET99" },
            { "r2_h2_realm_eq2_sp_unquoted", "Authorization: Basic realm== SECRET99", "SECRET99" },
            { "r2_h2_ansi_realm_eq2_sp_unquoted", "Authorization: \u001B[B\u001B[a\u001B[s\u001B[i\u001B[c realm== SECRET99", "SECRET99" },
        };

        [Theory]
        [MemberData(nameof(R2H2EmptyCommaAndMultiEqUnquotedPayloads))]
        public void R2H2_EmptyCommaElementsAndMultiEqUnquotedValue_RedactCleanly(string label, string payload, string forbidden)
        {
            var red = PaymosRedactor.RedactSecrets(payload);
            var disp = PaymosRedactor.SanitizeForDisplay(payload);

            Assert.DoesNotContain(forbidden, red, StringComparison.Ordinal);
            Assert.Contains(PaymosRedactor.Redacted, red, StringComparison.Ordinal);
            Assert.Equal(red, PaymosRedactor.RedactSecrets(red));

            Assert.DoesNotContain(forbidden, disp, StringComparison.Ordinal);
            Assert.Contains(PaymosRedactor.Redacted, disp, StringComparison.Ordinal);
            Assert.Equal(disp, PaymosRedactor.SanitizeForDisplay(disp));
            Assert.NotNull(label);
        }

        [Fact]
        public void R2H2_Base64PaddingFollowedByProse_AndWwwAuthDoubleComma_ZeroFalsePositives()
        {
            Assert.Equal("Basic [REDACTED] done", PaymosRedactor.RedactSecrets("Basic dXNlcjpwYXNz== done"));
            Assert.Equal(
                "WWW-Authenticate: Basic realm=\"Paymos\", , [REDACTED]",
                PaymosRedactor.RedactSecrets("WWW-Authenticate: Basic realm=\"Paymos\", , secret=\"SECRET99\""));
        }

        // -----------------------------------------------------------------
        // [R2-H3] Monotonic O(N) memoized re-fused control strings (>256 chars + 8K unterminated)
        // -----------------------------------------------------------------

        [Fact]
        public void R2H3_LongReFusedControlStrings_RedactAtAnyLengthAndStayLinearOn8KUnterminated()
        {
            var longOsc = "sk_te\u001B\u001B[0m]0;" + new string('x', 260) + "\u0007st_SECRET99";
            var redOsc = PaymosRedactor.RedactSecrets(longOsc);
            var dispOsc = PaymosRedactor.SanitizeForDisplay(longOsc);
            Assert.DoesNotContain("SECRET99", redOsc, StringComparison.Ordinal);
            Assert.Contains(PaymosRedactor.Redacted, redOsc, StringComparison.Ordinal);
            Assert.Equal(redOsc, PaymosRedactor.RedactSecrets(redOsc));
            Assert.DoesNotContain("SECRET99", dispOsc, StringComparison.Ordinal);
            Assert.Contains(PaymosRedactor.Redacted, dispOsc, StringComparison.Ordinal);

            var longDcs = "sk_te\u001B\u001B[0mP" + new string('x', 260) + "\u001B\\st_SECRET99";
            var redDcs = PaymosRedactor.RedactSecrets(longDcs);
            var dispDcs = PaymosRedactor.SanitizeForDisplay(longDcs);
            Assert.DoesNotContain("SECRET99", redDcs, StringComparison.Ordinal);
            Assert.Contains(PaymosRedactor.Redacted, redDcs, StringComparison.Ordinal);
            Assert.Equal(redDcs, PaymosRedactor.RedactSecrets(redDcs));
            Assert.DoesNotContain("SECRET99", dispDcs, StringComparison.Ordinal);
            Assert.Contains(PaymosRedactor.Redacted, dispDcs, StringComparison.Ordinal);

            // 8K unterminated `\x1b\x1b[0mP` + trailing secret: must NOT blind AND must stay strictly O(N)!
            var unterminated8k = string.Concat(System.Linq.Enumerable.Repeat("\u001B\u001B[0mP", 8_000)) + " sk_test_SECRET99";
            var sw = Stopwatch.StartNew();
            var out8k = PaymosRedactor.RedactSecrets(unterminated8k);
            sw.Stop();
            Assert.DoesNotContain("SECRET99", out8k, StringComparison.Ordinal);
            Assert.Contains(PaymosRedactor.Redacted, out8k, StringComparison.Ordinal);
            _output.WriteLine($"BENCH refuse_unterminated_8k: {sw.Elapsed.TotalMilliseconds:F2} ms");
            Assert.True(sw.ElapsedMilliseconds < 250, $"8K unterminated re-fused DCS took {sw.ElapsedMilliseconds}ms");
        }

        // -----------------------------------------------------------------
        // [R2-M1] Uniform ValidateAndNormalizeInvoiceProducts across PaymosPayloads & CreateSandboxInvoice
        // -----------------------------------------------------------------

        [Fact]
        public void R2M1_CreateSandboxInvoice_AppliesUniformProductValidationAndDescriptionNormalization()
        {
            var fixtures = new PaymosDeterministicFixtures(2026UL);

            // Empty product list rejected (must be 1..50 when non-null)
            Assert.Throws<PaymosConfigurationException>(() => fixtures.CreateSandboxInvoice(
                "awaiting_payment",
                "30.00",
                "USDT",
                "TRC20",
                products: Array.Empty<PaymosInvoiceProduct>()));

            // >50 products rejected
            var tooMany = new PaymosInvoiceProduct[51];
            for (var i = 0; i < tooMany.Length; i++)
            {
                tooMany[i] = new PaymosInvoiceProduct { Title = $"Item {i}", Quantity = 1, UnitAmount = "1.00" };
            }
            Assert.Throws<PaymosConfigurationException>(() => fixtures.CreateSandboxInvoice(
                "awaiting_payment",
                "51.00",
                "USDT",
                "TRC20",
                products: tooMany));

            // Whitespace-only description omitted; padded title/description trimmed identically to SerializeCreateInvoicePayload
            var inv = fixtures.CreateSandboxInvoice(
                "awaiting_payment",
                "30.00",
                "USDT",
                "TRC20",
                products: new[]
                {
                    new PaymosInvoiceProduct { Title = "  Item A  ", Description = "   \t  ", Quantity = 1, UnitAmount = "10.00" },
                    new PaymosInvoiceProduct { Title = "Item B", Description = "  Annual tier  ", Quantity = 2, UnitAmount = "10.00" },
                });

            Assert.NotNull(inv.Order.Products);
            Assert.Equal(2, inv.Order.Products!.Count);
            Assert.Equal("Item A", inv.Order.Products[0].Title);
            Assert.Null(inv.Order.Products[0].Description);
            Assert.Equal("Annual tier", inv.Order.Products[1].Description);

            var wireJson = JsonSerializer.Serialize(inv, PaymosPayloads.WireJsonOptions);
            using var doc = JsonDocument.Parse(wireJson);
            var arr = doc.RootElement.GetProperty("order").GetProperty("products");
            Assert.False(arr[0].TryGetProperty("description", out _));
            Assert.Equal("Annual tier", arr[1].GetProperty("description").GetString());
        }
    }
}
