using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Text.Json;
using Reqnroll;
using Reqnroll.BoDi;
using Xunit;
using Xunit.Abstractions;

namespace Paymos.Reqnroll.Tests
{
    public sealed class PaymosRound1AuditRegressionTests
    {
        private static readonly string BearerWord = string.Concat("Bea", "rer");
        private static readonly string WebhookPrefix = string.Concat("wh", "sec", "_");
        private readonly ITestOutputHelper _output;

        public PaymosRound1AuditRegressionTests(ITestOutputHelper output)
        {
            _output = output;
        }

        private sealed class CapturingOutputHelper : IReqnrollOutputHelper
        {
            public List<string> Lines { get; } = new List<string>();
            public List<string> Attachments { get; } = new List<string>();

            public void WriteLine(string message) => Lines.Add(message);
            public void WriteLine(string format, params object[] args) => Lines.Add(string.Format(format, args));
            public void AddAttachment(string filePath) => Attachments.Add(filePath);
        }

        // -----------------------------------------------------------------
        // [C1] Quoted scheme names + backslash parity
        // -----------------------------------------------------------------

        public static TheoryData<string, string, string> C1QuotedSchemePayloads() => new TheoryData<string, string, string>
        {
            { "c1_dq_basic_id", "\"Basic\" id=\"SECRET99\"", "SECRET99" },
            { "c1_dq_basic_realm_bws", "\"Basic\" realm = \"SECRET99\"", "SECRET99" },
            { "c1_sq_basic_realm", "'Basic' realm='SECRET99'", "SECRET99" },
            { "c1_even_bs_dq_basic", "\\\\\"Basic\" id=\"SECRET99\"", "SECRET99" },
            { "c1_ansi_dq_basic", "\"\u001B[31mBasic\" id=\"SECRET99\"", "SECRET99" },
            { "c1_dq_bearer_id", "\"" + BearerWord + "\" id=\"SECRET99\"", "SECRET99" },
            { "c1_sq_token_key", "'Token' key='SECRET99'", "SECRET99" },
        };

        [Theory]
        [MemberData(nameof(C1QuotedSchemePayloads))]
        public void C1_QuotedSchemeNamesAndBackslashParity_RedactCleanly(string label, string payload, string forbidden)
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
        public void C1_JsonQuotedAuthBase64Padding_PreservesSiblingJsonFields()
        {
            const string json = "{\"a\":\"Basic dXNlcjpwYXNz==\",\"b\":\"hello\"}";
            Assert.Equal("{\"a\":\"Basic [REDACTED]\",\"b\":\"hello\"}", PaymosRedactor.RedactSecrets(json));
        }

        // -----------------------------------------------------------------
        // [C2] Multi-'=' (== / ===) & comma-separated multi-param auth headers
        // -----------------------------------------------------------------

        public static TheoryData<string, string, string[]> C2MultiEqAndCommaPayloads() => new TheoryData<string, string, string[]>
        {
            { "c2_basic_realm_eq2", "Authorization: Basic realm==\"SECRET99\"", new[] { "SECRET99" } },
            { "c2_basic_realm_eq3", "Authorization: Basic realm===\"SECRET99\"", new[] { "SECRET99" } },
            { "c2_basic_realm_bws_eq2", "Authorization: Basic realm == \"SECRET99\"", new[] { "SECRET99" } },
            { "c2_basic_fooeqbar_bws", "Authorization: Basic foo=bar = \"SECRET99\"", new[] { "SECRET99" } },
            { "c2_bearer_comma_two_eq2", BearerWord + " a==\"SECRET1\", b==\"SECRET2\"", new[] { "SECRET1", "SECRET2" } },
            { "c2_basic_comma_realm_id", "Basic realm=\"ok\", id=\"SECRET99\"", new[] { "SECRET99" } },
            { "c2_www_auth_comma_secret", "WWW-Authenticate: Basic realm=\"Paymos\", secret=\"SECRET99\"", new[] { "SECRET99" } },
            { "c2_www_auth_eq2_no_exempt", "WWW-Authenticate: Basic realm==\"SECRET99\"", new[] { "SECRET99" } },
            { "c2_ansi_www_auth_comma_secret", "WWW-Authenticate: Basic \u001B[Krealm=\"Paymos\", secret=\"SECRET99\"", new[] { "SECRET99" } },
        };

        [Theory]
        [MemberData(nameof(C2MultiEqAndCommaPayloads))]
        public void C2_MultiEqualsAndCommaSeparatedAuthParams_RedactCleanly(string label, string payload, string[] forbiddenList)
        {
            var red = PaymosRedactor.RedactSecrets(payload);
            var disp = PaymosRedactor.SanitizeForDisplay(payload);

            foreach (var forbidden in forbiddenList)
            {
                Assert.DoesNotContain(forbidden, red, StringComparison.Ordinal);
                Assert.DoesNotContain(forbidden, disp, StringComparison.Ordinal);
            }

            Assert.Contains(PaymosRedactor.Redacted, red, StringComparison.Ordinal);
            Assert.Equal(red, PaymosRedactor.RedactSecrets(red));
            Assert.Contains(PaymosRedactor.Redacted, disp, StringComparison.Ordinal);
            Assert.Equal(disp, PaymosRedactor.SanitizeForDisplay(disp));
            Assert.NotNull(label);
        }

        [Fact]
        public void C2_WwwAuthenticateMultiParam_PreservesAllowedChallengeParamsAndRedactsSecret()
        {
            const string mixed = "WWW-Authenticate: Basic realm=\"Paymos\", secret=\"SECRET99\"";
            Assert.Equal("WWW-Authenticate: Basic realm=\"Paymos\", [REDACTED]", PaymosRedactor.RedactSecrets(mixed));

            const string allAllowed = "WWW-Authenticate: Basic realm=\"Paymos\", charset=\"UTF-8\"";
            Assert.Equal(allAllowed, PaymosRedactor.RedactSecrets(allAllowed));

            const string trailingProse = "Basic realm=\"ok\", done";
            var redTrailing = PaymosRedactor.RedactSecrets(trailingProse);
            Assert.EndsWith(", done", redTrailing, StringComparison.Ordinal);
        }

        // -----------------------------------------------------------------
        // [C3] Bare-ESC re-fusion (full CSI, bounded <=256 control strings, nF, 2-byte ESC)
        // -----------------------------------------------------------------

        public static TheoryData<string, string, string> C3BareEscReFusionPayloads() => new TheoryData<string, string, string>
        {
            { "c3_refuse_K", "sk_t\u001B\u001B[0m[Kest_SECRET99", "SECRET99" },
            { "c3_refuse_2J", "sk_t\u001B\u001B[0m[2Jest_SECRET99", "SECRET99" },
            { "c3_refuse_1_1H", "sk_t\u001B\u001B[0m[1;1Hest_SECRET99", "SECRET99" },
            { "c3_refuse_dec_25l", "sk_t\u001B\u001B[0m[?25lest_SECRET99", "SECRET99" },
            { "c3_refuse_osc_bounded", "sk_t\u001B\u001B[0m]0;title\u0007est_SECRET99", "SECRET99" },
            { "c3_refuse_dcs_bounded", "sk_t\u001B\u001B[0mPabc\u001B\\est_SECRET99", "SECRET99" },
            { "c3_refuse_unterminated_antiblind", "\u001B\u001B[0mP" + new string('x', 300) + " sk_test_SECRET99", "SECRET99" },
            { "c3_refuse_nf", "HMAC\u001B\u001B[0m-SHA256 mykey:SECRET99", "SECRET99" },
            { "c3_refuse_2byte", "s\u001B\u001B[0m7k_test_SECRET99", "SECRET99" },
        };

        [Theory]
        [MemberData(nameof(C3BareEscReFusionPayloads))]
        public void C3_BareEscReFusionAllIntroducers_RedactAndSanitizeCleanly(string label, string payload, string forbidden)
        {
            var red = PaymosRedactor.RedactSecrets(payload);
            var disp = PaymosRedactor.SanitizeForDisplay(payload);

            Assert.DoesNotContain(forbidden, red, StringComparison.Ordinal);
            Assert.Contains(PaymosRedactor.Redacted, red, StringComparison.Ordinal);
            Assert.Equal(red, PaymosRedactor.RedactSecrets(red));

            Assert.DoesNotContain(forbidden, disp, StringComparison.Ordinal);
            Assert.Contains(PaymosRedactor.Redacted, disp, StringComparison.Ordinal);
            Assert.DoesNotContain("\u001B", disp, StringComparison.Ordinal);
            Assert.Equal(disp, PaymosRedactor.SanitizeForDisplay(disp));
            Assert.NotNull(label);
        }

        [Fact]
        public void C3_SanitizeForDisplay_StripsReFusedCsiAndBoundedOsc()
        {
            Assert.Equal("Hello", PaymosRedactor.SanitizeForDisplay("\u001B\u001B[0m[?25lHello"));
            Assert.Equal("Hello", PaymosRedactor.SanitizeForDisplay("\u001B\u001B[0m[2JHello"));
            Assert.Equal("Hello", PaymosRedactor.SanitizeForDisplay("\u001B\u001B[0m]0;t\u0007Hello"));
        }

        // -----------------------------------------------------------------
        // [C4] VT500/ECMA-48 embedded C0/DEL inside ESC/CSI
        // -----------------------------------------------------------------

        public static TheoryData<string, string, string> C4Vt500EmbeddedControlPayloads() => new TheoryData<string, string, string>
        {
            { "c4_esc_nul_csi", "s\u001B\u0000[31mk_test_SECRET99", "SECRET99" },
            { "c4_csi_del_sgr", "s\u001B[31\u007Fmk_test_SECRET99", "SECRET99" },
            { "c4_hmac_csi_del", "HMAC-SHA\u001B[31\u007Fm256 mykey:SECRET99", "SECRET99" },
            { "c4_both_nul_and_del", "s\u001B\u0000[31\u007Fmk_test_SECRET99", "SECRET99" },
        };

        [Theory]
        [MemberData(nameof(C4Vt500EmbeddedControlPayloads))]
        public void C4_Vt500EmbeddedC0AndDelInsideEscCsi_RedactCleanly(string label, string payload, string forbidden)
        {
            var red = PaymosRedactor.RedactSecrets(payload);
            var disp = PaymosRedactor.SanitizeForDisplay(payload);

            Assert.DoesNotContain(forbidden, red, StringComparison.Ordinal);
            Assert.Contains(PaymosRedactor.Redacted, red, StringComparison.Ordinal);
            Assert.Equal(red, PaymosRedactor.RedactSecrets(red));

            Assert.DoesNotContain(forbidden, disp, StringComparison.Ordinal);
            Assert.Contains(PaymosRedactor.Redacted, disp, StringComparison.Ordinal);
            Assert.DoesNotContain("\u001B", disp, StringComparison.Ordinal);
            Assert.Equal(disp, PaymosRedactor.SanitizeForDisplay(disp));
            Assert.NotNull(label);
        }

        // -----------------------------------------------------------------
        // [C5] ANSI/C1 control strings blinding auth headers & v1= in RedactSecrets
        // -----------------------------------------------------------------

        public static TheoryData<string, string, string> C5ControlStringBodyPayloads() => new TheoryData<string, string, string>
        {
            { "c5_dcs_auth_basic", "\u001BPAuthorization: Basic SECRET99\u001B\\", "SECRET99" },
            { "c5_osc_bearer", "\u001B]0;" + BearerWord + " SECRET99\u0007", "SECRET99" },
            { "c5_osc_v1", "\u001B]0;v1=0123456789abcdef0123456789abcdef\u0007", "0123456789abcdef" },
            { "c5_apc_auth_basic", "\u001B_Authorization: Basic SECRET99\u001B\\", "SECRET99" },
            { "c5_pm_bearer", "\u001B^" + BearerWord + " SECRET99\u001B\\", "SECRET99" },
            { "c5_sos_bearer", "\u001BX" + BearerWord + " SECRET99\u001B\\", "SECRET99" },
            { "c5_c1_dcs_auth", "\u0090Authorization: Basic SECRET99\u009C", "SECRET99" },
            { "c5_c1_osc_bearer", "\u009D0;" + BearerWord + " SECRET99\u0007", "SECRET99" },
            { "c5_unterminated_dcs", "\u001BPAuthorization: Basic SECRET99", "SECRET99" },
            { "c5_osc_percent_encoded", "\u001B]0;sk_test_%53%45%43%52%45%54\u0007", "%53%45%43" },
        };

        [Theory]
        [MemberData(nameof(C5ControlStringBodyPayloads))]
        public void C5_ControlStringBodySecrets_RedactInRedactSecretsAndSanitize(string label, string payload, string forbidden)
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

        [Fact]
        public void C5_BenignControlStringsAndLinearStress_StayZeroFpAndFast()
        {
            const string benignOsc = "\u001B]0;Hello World\u0007";
            Assert.Equal(benignOsc, PaymosRedactor.RedactSecrets(benignOsc));

            const string benignWwwOsc = "\u001B]0;WWW-Authenticate: Basic realm=\"Paymos\"\u0007";
            Assert.Equal(benignWwwOsc, PaymosRedactor.RedactSecrets(benignWwwOsc));

            // O(N) stress: 10K comma params + 12.5K empty OSCs
            var commaStress = "WWW-Authenticate: Basic " + string.Join(", ", System.Linq.Enumerable.Repeat("realm=\"Paymos\"", 2_000));
            var sw = Stopwatch.StartNew();
            var commaOut = PaymosRedactor.RedactSecrets(commaStress);
            sw.Stop();
            Assert.Equal(commaStress, commaOut);
            _output.WriteLine($"BENCH comma_2k_www_auth: {sw.Elapsed.TotalMilliseconds:F2} ms");
            Assert.True(sw.ElapsedMilliseconds < 250, $"comma_2k_www_auth took {sw.ElapsedMilliseconds}ms");

            var oscFlood = string.Concat(System.Linq.Enumerable.Repeat("\u001B]", 12_500)) + "\u0007";
            sw.Restart();
            var oscOut = PaymosRedactor.RedactSecrets(oscFlood);
            sw.Stop();
            Assert.Equal(oscFlood, oscOut);
            _output.WriteLine($"BENCH osc_12500: {sw.Elapsed.TotalMilliseconds:F2} ms");
            Assert.True(sw.ElapsedMilliseconds < 250, $"osc_12500 took {sw.ElapsedMilliseconds}ms");
        }

        // -----------------------------------------------------------------
        // [H1] & [L3] PaymosRedactingOutputHelper: AddAttachment + WriteLine(format, args)
        // -----------------------------------------------------------------

        [Fact]
        public void H1_And_L3_RedactingOutputHelper_HardensAddAttachmentAndFormatHandling()
        {
            var harness = new PaymosScenarioContext();
            harness.RegisterSecretForRedaction("CustomScenarioSecret99");
            var inner = new CapturingOutputHelper();
            var helper = new PaymosRedactingOutputHelper(inner, harness);

            // [H1] Lone surrogate rejected
            Assert.Throws<PaymosConfigurationException>(() => helper.AddAttachment("logs/\uD800bad.txt"));

            // [H1] Registered custom secret in attachment path rejected
            Assert.Throws<PaymosConfigurationException>(() => helper.AddAttachment("logs/CustomScenarioSecret99.json"));

            // [H1] v1 hex signature in attachment path rejected
            Assert.Throws<PaymosConfigurationException>(() => helper.AddAttachment("logs/v1=0123456789abcdef.txt"));

            // Benign path accepted
            helper.AddAttachment("reports/clean-summary.json");
            Assert.Single(inner.Attachments);

            // [L3] null format does not throw
            helper.WriteLine(null!, "ignored");

            // [L3] Malformed format string with secret argument catches FormatException without leaking secret
            helper.WriteLine("broken {0} {99}", "CustomScenarioSecret99");
            Assert.All(inner.Lines, line => Assert.DoesNotContain("CustomScenarioSecret99", line, StringComparison.Ordinal));
            Assert.Contains(inner.Lines, line => line.Contains(PaymosRedactor.Redacted, StringComparison.Ordinal));
        }

        // -----------------------------------------------------------------
        // [H2] CompletedAt >= ExpiresAt & PaidLateAt >= ExpiresAt invariants
        // -----------------------------------------------------------------

        [Fact]
        public void H2_ExpiredUnderpaidAndPaidLateTimestampInvariants_EnforcedEndToEnd()
        {
            var fixtures = new PaymosDeterministicFixtures(77UL);
            var expired = fixtures.CreateSandboxInvoice("expired", "100.00", "USDC", "BASE");
            Assert.NotNull(expired.ExpiresAt);
            Assert.NotNull(expired.CompletedAt);
            Assert.True(expired.CompletedAt!.Value >= expired.ExpiresAt!.Value);

            var underpaid = fixtures.CreateSandboxInvoice("underpaid", "50.00", "USDT", "TRC20");
            Assert.NotNull(underpaid.ExpiresAt);
            Assert.NotNull(underpaid.CompletedAt);
            Assert.True(underpaid.CompletedAt!.Value >= underpaid.ExpiresAt!.Value);

            // paid_late_at < expires_at rejected in fixture builder
            Assert.Throws<PaymosConfigurationException>(() => fixtures.CreateSandboxInvoice(
                "expired",
                "100.00",
                "USDC",
                "BASE",
                createdAtSeconds: 1_700_000_000L,
                paidLateAtSeconds: 1_700_000_100L));

            // DeliverSignedWebhook("invoice.paid_late") rejects timestampOverride < expires_at
            var ctx = new PaymosScenarioContext();
            ctx.ConfigureSandboxWebhookSecret();
            var inv = ctx.CreateInvoice("expired", "100.00", "USDC", "BASE");
            Assert.Throws<PaymosConfigurationException>(() => ctx.DeliverSignedWebhook(
                "invoice.paid_late",
                timestampOverride: inv.CreatedAt + 60L));

            // DeliverSignedWebhook("invoice.paid_late") without override enforces PaidLateAt >= ExpiresAt
            var res = ctx.DeliverSignedWebhook("invoice.paid_late");
            Assert.True(res.Valid);
            Assert.NotNull(ctx.CurrentInvoice!.PaidLateAt);
            Assert.True(ctx.CurrentInvoice.PaidLateAt!.Value >= ctx.CurrentInvoice.ExpiresAt!.Value);
        }

        // -----------------------------------------------------------------
        // [H3] LastProblemDetails 409 invalid_status_transition preserved
        // -----------------------------------------------------------------

        [Fact]
        public void H3_InvalidStatusTransitionWebhook_Preserves409ProblemDetails()
        {
            var ctx = new PaymosScenarioContext();
            ctx.ConfigureSandboxWebhookSecret();
            ctx.CreateInvoice("awaiting_client", "100.00", "USD");

            // awaiting_client -> paid is forbidden by Invoice.cs transition table
            var res = ctx.DeliverSignedWebhook("invoice.paid");
            Assert.True(res.Valid);
            Assert.Equal("awaiting_client", ctx.CurrentInvoice!.Status.Value);
            Assert.NotNull(ctx.LastProblemDetails);
            Assert.Equal(409, ctx.LastProblemDetails!.Status);
            Assert.Equal("invalid_status_transition", ctx.LastProblemDetails.Code);
        }

        // -----------------------------------------------------------------
        // [H4] Case-sensitive wgt_ ban on POST /v1/invoices
        // -----------------------------------------------------------------

        [Fact]
        public void H4_WidgetPrefixBan_IsCaseSensitiveLikeWidgetInvoiceRules()
        {
            Assert.Throws<PaymosConfigurationException>(() => PaymosPayloads.SerializeCreateInvoicePayload(
                new PaymosCreateInvoiceRequest
                {
                    ProjectId = "prj_1234",
                    Amount = "25.00",
                    Currency = "USD",
                    ExternalOrderId = "wgt_lowercase_blocked",
                }));

            var upperJson = PaymosPayloads.SerializeCreateInvoicePayload(
                new PaymosCreateInvoiceRequest
                {
                    ProjectId = "prj_1234",
                    Amount = "25.00",
                    Currency = "USD",
                    ExternalOrderId = "WGT_order_uppercase_1",
                });
            using var doc = JsonDocument.Parse(upperJson);
            Assert.Equal("WGT_order_uppercase_1", doc.RootElement.GetProperty("external_order_id").GetString());
        }

        // -----------------------------------------------------------------
        // [H5] Constant-work rejection on non-whsec_ secret (never returns Valid=true)
        // -----------------------------------------------------------------

        [Fact]
        public void H5_NonWhsecSecret_RunsConstantWorkAndNeverVerifies()
        {
            const string body = "{\"event_id\":\"evt_1\",\"event_type\":\"invoice.paid\",\"version\":1,\"occurred_at\":1700000000,\"data\":{\"is_test\":true}}";
            const long ts = 1_700_000_000L;
            var validSecret = WebhookPrefix + "test_valid_secret_0001";
            var sigHeader = PaymosWebhookVerifier.BuildSignatureHeader(validSecret, ts, body);

            var res = PaymosWebhookVerifier.VerifyDetailed(
                body,
                sigHeader,
                secret: "not_a_valid_prefix_secret",
                nowSeconds: ts);

            Assert.False(res.Valid);
            Assert.Equal("invalid_secret", res.Reason);
        }

        // -----------------------------------------------------------------
        // [H6] Reorg regression transitions confirming/underpaid_waiting -> awaiting_payment
        // -----------------------------------------------------------------

        [Fact]
        public void H6_InvoiceTransitions_AllowReorgRegressionToAwaitingPayment()
        {
            Assert.True(PaymosCatalog.CanTransitionInvoiceStatus("confirming", "awaiting_payment"));
            Assert.True(PaymosCatalog.CanTransitionInvoiceStatus("underpaid_waiting", "awaiting_payment"));

            var ctx = new PaymosScenarioContext();
            ctx.ConfigureSandboxWebhookSecret();
            ctx.CreateInvoice("confirming", "50.00", "USDT", "TRC20");

            var res = ctx.DeliverSignedWebhook("invoice.awaiting_payment");
            Assert.True(res.Valid);
            Assert.Null(ctx.LastProblemDetails);
            Assert.Equal("awaiting_payment", ctx.CurrentInvoice!.Status.Value);
        }

        // -----------------------------------------------------------------
        // [H7] Strict Sandbox is_test: true enforcement in fixtures & ProcessDelivery
        // -----------------------------------------------------------------

        [Fact]
        public void H7_NonSandboxInvoiceAndWebhook_AreRejectedFailClosed()
        {
            var fixtures = new PaymosDeterministicFixtures(99UL);
            var liveInvoice = fixtures.CreateSandboxInvoice("paid", "20.00", "USDT", "TRC20") with { IsTest = false };
            var secret = fixtures.NextSandboxWebhookSecret();

            Assert.Throws<PaymosConfigurationException>(() => fixtures.CreateSandboxRefund(liveInvoice, PaymosRefundMode.Full, "ord-live-1"));
            Assert.Throws<PaymosConfigurationException>(() => fixtures.BuildSignedInvoiceWebhook("invoice.paid", liveInvoice, secret, 1_700_000_000L));

            // ProcessDelivery rejects signed webhook with is_test: false
            var ctx = new PaymosScenarioContext();
            var scSecret = ctx.ConfigureSandboxWebhookSecret();
            const long ts = 1_700_000_000L;
            ctx.CurrentTimestampSeconds = ts;
            const string rawLiveBody = "{\"event_id\":\"evt_live_001\",\"event_type\":\"invoice.paid\",\"version\":1,\"occurred_at\":1700000000,\"data\":{\"invoice_id\":\"inv_abc123\",\"is_test\":false}}";
            var header = PaymosWebhookVerifier.BuildSignatureHeader(scSecret, ts, rawLiveBody);
            var env = new PaymosSignedWebhookEnvelope("evt_live_001", "invoice.paid", 1, ts, ts, rawLiveBody, header, IsTest: false);

            var res = ctx.DeliverWebhookEnvelope(env);
            Assert.False(res.Valid);
            Assert.Equal("sandbox_only", res.Reason);
            Assert.NotNull(ctx.LastProblemDetails);
            Assert.Equal(400, ctx.LastProblemDetails!.Status);
            Assert.Equal("sandbox_only", ctx.LastProblemDetails.Code);
        }

        // -----------------------------------------------------------------
        // [M1] ReqnrollPlugin checks scenarioContainer first & re-wraps outer PaymosRedactingOutputHelper
        // -----------------------------------------------------------------

        [Fact]
        public void M1_PluginRegistration_ChecksScenarioContainerFirstAndRebindsForeignHarness()
        {
            var innerSink = new CapturingOutputHelper();
            var foreignHarness = new PaymosScenarioContext();
            foreignHarness.RegisterSecretForRedaction("ForeignOnlySecret11");
            var foreignWrapped = new PaymosRedactingOutputHelper(innerSink, foreignHarness);

            // Ancestor has an already-wrapped helper bound to foreignHarness
            var parentContainer = new ObjectContainer();
            parentContainer.RegisterInstanceAs<IReqnrollOutputHelper>(foreignWrapped);

            var scenarioB = new ObjectContainer(parentContainer);
            PaymosReqnrollPlugin.RegisterScenarioServices(scenarioB);

            var harnessB = scenarioB.Resolve<IPaymosScenarioHarness>();
            harnessB.RegisterSecretForRedaction("ScenarioBSecret22");
            var outputB = scenarioB.Resolve<IReqnrollOutputHelper>();

            outputB.WriteLine("SecretB=ScenarioBSecret22");
            var line = Assert.Single(innerSink.Lines);
            Assert.DoesNotContain("ScenarioBSecret22", line, StringComparison.Ordinal);
            Assert.Contains(PaymosRedactor.Redacted, line, StringComparison.Ordinal);

            // Direct scenarioContainer registration takes precedence over ancestor registration
            var parentSink = new CapturingOutputHelper();
            var localSink = new CapturingOutputHelper();
            var outer = new ObjectContainer();
            outer.RegisterInstanceAs<IReqnrollOutputHelper>(parentSink);
            var localScenario = new ObjectContainer(outer);
            localScenario.RegisterInstanceAs<IReqnrollOutputHelper>(localSink);

            PaymosReqnrollPlugin.RegisterScenarioServices(localScenario);
            var localOut = localScenario.Resolve<IReqnrollOutputHelper>();
            localOut.WriteLine("hello local");
            Assert.Empty(parentSink.Lines);
            Assert.Single(localSink.Lines);
        }

        // -----------------------------------------------------------------
        // [M2] & [M3] & [L1] Strict WireJsonOptions, Product description trim/omit, PriceId & FirstIncludedBlockTimestamp
        // -----------------------------------------------------------------

        [Fact]
        public void M2_M3_L1_WireJsonStrictNumbersDescriptionNormalizationAndOptionalFields()
        {
            // [M2] Reject stringified integer for quantity
            Assert.Throws<JsonException>(() => JsonSerializer.Deserialize<PaymosInvoiceProduct>(
                "{\"title\":\"Plan\",\"quantity\":\"2\",\"unit_amount\":\"10.00\"}",
                PaymosPayloads.WireJsonOptions));

            var validProd = JsonSerializer.Deserialize<PaymosInvoiceProduct>(
                "{\"title\":\"Plan\",\"quantity\":2,\"unit_amount\":\"10.00\"}",
                PaymosPayloads.WireJsonOptions);
            Assert.Equal(2, validProd!.Quantity);

            // [M3] Whitespace-only description omitted; padded description trimmed
            var invJson = PaymosPayloads.SerializeCreateInvoicePayload(new PaymosCreateInvoiceRequest
            {
                ProjectId = "prj_1234",
                ExternalOrderId = "ord-prod-1",
                Amount = "30.00",
                Currency = "USD",
                Products = new[]
                {
                    new PaymosInvoiceProduct { Title = "Item A", Description = "   \t  ", Quantity = 1, UnitAmount = "10.00" },
                    new PaymosInvoiceProduct { Title = "Item B", Description = "  Monthly tier  ", Quantity = 1, UnitAmount = "20.00" },
                },
            });
            using (var doc = JsonDocument.Parse(invJson))
            {
                var arr = doc.RootElement.GetProperty("products");
                Assert.False(arr[0].TryGetProperty("description", out _));
                Assert.Equal("Monthly tier", arr[1].GetProperty("description").GetString());
            }

            // [L1] PriceId on PaymosInvoiceOrder & FirstIncludedBlockTimestamp on PaymosPaymentChannelDeposit
            var orderWithPrice = new PaymosInvoiceOrder
            {
                ExternalId = "ord-1",
                PriceId = "prc_abc123",
                Amount = "10.00",
                Currency = "USD",
            };
            var orderJson = JsonSerializer.Serialize(orderWithPrice, PaymosPayloads.WireJsonOptions);
            Assert.Contains("\"price_id\":\"prc_abc123\"", orderJson, StringComparison.Ordinal);

            var orderWithoutPrice = orderWithPrice with { PriceId = null };
            Assert.DoesNotContain("price_id", JsonSerializer.Serialize(orderWithoutPrice, PaymosPayloads.WireJsonOptions), StringComparison.Ordinal);

            var depositWithBlockTs = new PaymosPaymentChannelDeposit
            {
                Id = "pcd_1",
                PaymentChannelId = "pc_1",
                ProjectId = "prj_1",
                PaymentChannelExternalId = "cust-1",
                Status = "confirmed",
                IsFinal = true,
                IsTest = true,
                Currency = "USDT",
                Network = "TRC20",
                ChainId = 728126428,
                Gross = "100.00",
                Fee = "1.00",
                Net = "99.00",
                TxHash = "0x1234",
                TransferId = "tr_1",
                DestinationAddress = "T1234",
                BlockHeight = 500,
                CreatedAt = 1_700_000_000L,
                UpdatedAt = 1_700_000_030L,
                FirstIncludedBlockTimestamp = 1_700_000_015L,
            };
            var depJson = JsonSerializer.Serialize(depositWithBlockTs, PaymosPayloads.WireJsonOptions);
            Assert.Contains("\"first_included_block_timestamp\":1700000015", depJson, StringComparison.Ordinal);

            var depositWithoutBlockTs = depositWithBlockTs with { FirstIncludedBlockTimestamp = null };
            Assert.DoesNotContain(
                "first_included_block_timestamp",
                JsonSerializer.Serialize(depositWithoutBlockTs, PaymosPayloads.WireJsonOptions),
                StringComparison.Ordinal);
        }

        // -----------------------------------------------------------------
        // [M4] No synthetic payment on expired awaiting_client + real fiat conversion
        // -----------------------------------------------------------------

        [Fact]
        public void M4_ExpiredAwaitingClientKeepsNullPayment_AndFiatUsesRealConversion()
        {
            var ctx1 = new PaymosScenarioContext();
            ctx1.ConfigureSandboxWebhookSecret();
            ctx1.CreateInvoice("awaiting_client", "250.00", "EUR");
            Assert.Null(ctx1.CurrentInvoice!.Payment);

            var expRes = ctx1.DeliverSignedWebhook("invoice.expired");
            Assert.True(expRes.Valid);
            Assert.Equal("expired", ctx1.CurrentInvoice.Status.Value);
            Assert.Null(ctx1.CurrentInvoice.Payment);

            var ctx2 = new PaymosScenarioContext();
            ctx2.ConfigureSandboxWebhookSecret();
            ctx2.CreateInvoice("awaiting_client", "250.00", "EUR");
            var payRes = ctx2.DeliverSignedWebhook("invoice.awaiting_payment");
            Assert.True(payRes.Valid);
            Assert.NotNull(ctx2.CurrentInvoice!.Payment);
            Assert.Equal("250.00", ctx2.CurrentInvoice.Payment!.Expected);
        }

        // -----------------------------------------------------------------
        // [M5] Overflow guards on BigInteger minor units, AdvanceClock, and DeliverExpired
        // -----------------------------------------------------------------

        [Fact]
        public void M5_OverflowGuards_RejectOutOfRangeAmountsClockAndExpiredSkew()
        {
            var fixtures = new PaymosDeterministicFixtures(55UL);
            Assert.Throws<PaymosConfigurationException>(() =>
                fixtures.CreateSandboxInvoice("paid", "99999999999999999999.00", "USDT", "TRC20"));

            Assert.Throws<PaymosConfigurationException>(() =>
                fixtures.CreateSandboxInvoice("paid_over", "90000000000000000.00", "USDT", "TRC20"));

            var ctx = new PaymosScenarioContext();
            ctx.ConfigureSandboxWebhookSecret();
            ctx.CreateInvoice("awaiting_payment", "10.00", "USDT", "TRC20");

            Assert.Throws<PaymosConfigurationException>(() => ctx.AdvanceClock(long.MaxValue));
            Assert.Throws<PaymosConfigurationException>(() => ctx.AdvanceClock(PaymosCatalog.MaxUnixTimestamp));

            var webhooks = new PaymosWebhookTestContext(ctx);
            Assert.Throws<PaymosConfigurationException>(() => webhooks.DeliverExpired(skewSeconds: 0));
            Assert.Throws<PaymosConfigurationException>(() => webhooks.DeliverExpired(skewSeconds: -10));

            // Huge skew clamps safely to timestamp >= 1 instead of producing <= 0 or underflow
            var expRes = webhooks.DeliverExpired(skewSeconds: ctx.CurrentTimestampSeconds + 10_000L);
            Assert.False(expRes.Valid);
            Assert.Equal("timestamp_skew", expRes.Reason);
            Assert.Equal(1L, webhooks.LastEnvelope!.TimestampSeconds);
        }

        // -----------------------------------------------------------------
        // [L2] Fiat invoice on USDC-only networks (BASE, SUI) defaults to USDC
        // -----------------------------------------------------------------

        [Fact]
        public void L2_FiatOrderOnUsdcOnlyNetworks_DefaultsPaymentCurrencyToUsdc()
        {
            var fixtures = new PaymosDeterministicFixtures(123UL);
            var baseInv = fixtures.CreateSandboxInvoice("awaiting_payment", "50.00", "USD", network: "BASE");
            Assert.Equal("USDC", baseInv.Payment!.Currency);
            Assert.Equal("BASE", baseInv.Payment.Network);
            Assert.Equal(8453L, baseInv.Payment.ChainId);

            var suiInv = fixtures.CreateSandboxInvoice("awaiting_payment", "50.00", "USD", network: "SUI");
            Assert.Equal("USDC", suiInv.Payment!.Currency);
            Assert.Equal("SUI", suiInv.Payment.Network);
            Assert.Equal(-21L, suiInv.Payment.ChainId);
        }
    }
}
