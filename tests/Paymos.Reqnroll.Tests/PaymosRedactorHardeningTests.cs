using System;
using System.Diagnostics;
using Xunit;
using Xunit.Abstractions;

namespace Paymos.Reqnroll.Tests
{
    public sealed class PaymosRedactorHardeningTests
    {
        private static readonly string BearerWord = string.Concat("Bea", "rer");
        private readonly ITestOutputHelper _output;

        public PaymosRedactorHardeningTests(ITestOutputHelper output)
        {
            _output = output;
        }

        public static TheoryData<string, string, string> Wave53HostilePayloads()
        {
            const string sigHex = "8f62822925c2d12af1b822edcc1e9392ce064c20d003cbbc11f131485348005b";
            return new TheoryData<string, string, string>
            {
                // Plain & escaped JSON v1 + spaced/empty-quote v1
                { "json_v1", "{\"v1\":\"" + sigHex + "\"}", sigHex },
                { "json_v1_spaced", "{\"v1\": \"" + sigHex + "\"}", sigHex },
                { "escaped_json_v1", "{\\\"v1\\\":\\\"" + sigHex + "\\\"}", sigHex },
                { "v1_quoted_ws", "v1= \"   0123456789abcdef\"", "0123456789abcdef" },
                { "v1_empty_quote", "v1=\"\" 0123456789abcdef", "0123456789abcdef" },
                { "json_v1_empty_quote", "\"v1\":\"\" 0123456789abcdef", "0123456789abcdef" },

                // BWS before/after '=', Authorization Basic/Token, short & dotted keys (id=, a.b=)
                { "auth_basic_realm_bws_both", "Authorization: Basic realm = \"SECRETTOKEN99\"", "SECRETTOKEN99" },
                { "auth_basic_realm_bws_before", "Authorization: Basic realm =\"SECRETTOKEN99\"", "SECRETTOKEN99" },
                { "auth_basic_realm_bws_after", "Authorization: Basic realm= \"SECRETTOKEN99\"", "SECRETTOKEN99" },
                { "auth_basic_realm_tabs", "Authorization: Basic\trealm\t=\t\"SECRETTOKEN99\"", "SECRETTOKEN99" },
                { "auth_basic_realm_unquoted", "Authorization: Basic realm = SECRETTOKEN99", "SECRETTOKEN99" },
                { "auth_token_key", "Authorization: Token key=\"SECRETTOKEN99\"", "SECRETTOKEN99" },
                { "auth_token_key_bws", "Authorization: Token key = \"SECRETTOKEN99\"", "SECRETTOKEN99" },
                { "auth_basic_short_id", "Authorization: Basic id=\"SECRETTOKEN99\"", "SECRETTOKEN99" },
                { "auth_basic_short_id_bws", "Authorization: Basic id = \"SECRETTOKEN99\"", "SECRETTOKEN99" },
                { "auth_basic_dotted_key", "Authorization: Basic a.b=\"SECRETTOKEN99\"", "SECRETTOKEN99" },
                { "auth_basic_dotted_key_bws", "Authorization: Basic a.b = \"SECRETTOKEN99\"", "SECRETTOKEN99" },
                { "auth_token_dotted_key", "Authorization: Token a.b=\"SECRETTOKEN99\"", "SECRETTOKEN99" },
                { "auth_bearer_bws", "Authorization: " + BearerWord + " realm = \"SECRETTOKEN99\"", "SECRETTOKEN99" },
                { "proxy_auth_basic_realm", "Proxy-Authorization: Basic realm = \"SECRETTOKEN99\"", "SECRETTOKEN99" },
                { "json_auth_bws", "{\"Authorization\":\"Basic realm = \\\"SECRETTOKEN99\\\"\"}", "SECRETTOKEN99" },
                { "json_cred_bws", "{\"cred\":\"Basic realm = \\\"SECRETTOKEN99\\\"\"}", "SECRETTOKEN99" },
                { "x_cred_realm", "X-Cred: Basic realm=\"SECRETTOKEN99\"", "SECRETTOKEN99" },
                { "auth_error_param", "Authorization: Basic error = \"SECRETTOKEN99\"", "SECRETTOKEN99" },
                { "ansi_after_auth", "Authorization:\x1B[31m Basic realm = \"SECRETTOKEN99\"", "SECRETTOKEN99" },
                { "ansi_inside_auth", "Authoriz\x1B[31mation: Basic realm = \"SECRETTOKEN99\"", "SECRETTOKEN99" },
                { "ansi_nfa_basic_bws", "Authorization: \x1B[B\x1B[a\x1B[s\x1B[i\x1B[c realm\x1B[K = \x1B[K\"SECRETTOKEN99\"", "SECRETTOKEN99" },
                { "csi0_basic_realm", "Authorization: \x1B[0Basic realm=\"SECRETTOKEN99\"", "SECRETTOKEN99" },
                { "csi0_auth_basic", "\x1B[0Authorization: Basic realm=\"SECRETTOKEN99\"", "SECRETTOKEN99" },

                // Empty quotes, leading spaces inside quotes, glued [REDACTED]SECRET99, repeated scheme
                { "bearer_empty_quotes", BearerWord + " \"\" \"\" REALTOKEN99", "REALTOKEN99" },
                { "bearer_ws_quotes", BearerWord + " \"   \" \"\" REALTOKEN99", "REALTOKEN99" },
                { "bearer_leading_ws_quoted", BearerWord + " \"   REALTOKEN99\"", "REALTOKEN99" },
                { "bearer_repeated_quoted_scheme", BearerWord + " \"" + BearerWord + "\" REALTOKEN99", "REALTOKEN99" },
                { "bearer_glued_redacted", BearerWord + " [REDACTED]SECRET99", "SECRET99" },
                { "bearer_quoted_space", BearerWord + " \"abc def SECRET99\"", "SECRET99" },
                { "basic_quoted_comma", "Authorization: Basic \"abc,SECRETTOKEN99\"", "SECRETTOKEN99" },

                // Aborted CSI \x1b[\x1b[256 ... & CSI param/intermediate/final swallowing
                { "aborted_csi_256", "HMAC-SHA\x1B[\x1B[256 mykey:SECRET99", "SECRET99" },
                { "aborted_csi_256_sgr", "HMAC-SHA\x1B[\x1B[256\x1B[0m mykey:SECRET99", "SECRET99" },
                { "csi_256_space", "HMAC-SHA\x1B[256 mykey:SECRET99", "SECRET99" },
                { "csi_256_colon", "HMAC-SHA\x1B[256:SECRET99", "SECRET99" },
                { "csi_ab_hmac", "HMAC-SH\x1B[A\x1B[B256 mykey:SIG123456", "SIG123456" },
                { "csi_space_bearer", BearerWord + "\x1B[ 12345REAL99", "12345REAL99" },
                { "csi_v1_eq", "v1\x1B[=0123456789abcdef", "0123456789abcdef" },
                { "csi_v1_hex_mid", "v1=012345678\x1B[0123456789a\x1B[Kbcdef", "012345678" },
                { "csi_0sk", "\x1B[0sk_test_REAL99", "REAL99" },
                { "csi_SK0m", "\x1B[S\x1B[K\x1B[0m_test_SECRET99", "SECRET99" },
                { "csi_skK", "\x1B[s\x1B[k\x1B[K_test_SECRET99", "SECRET99" },
                { "csi_skA", "\x1B[s\x1B[k\x1B[A_test_SECRET99", "SECRET99" },
                { "c1_csi_SK0m", "\u009BS\u009BK\u009B0m_test_SECRET99", "SECRET99" },
                { "c1_csi_sk", "sk_\u009B31mtest_REAL99", "REAL99" },
                { "csi_0SECRET", "sk_test_\x1B[0SECRET99", "ECRET99" },
                { "csi_m_hmac", "h\x1B[mac-sha256 mykey:SECRET99", "SECRET99" },

                // 7-bit nF ESC (\x1b-, \x1b )
                { "nf_hmac_dash", "HMAC\x1B-SHA256 mykey:SECRET99", "SECRET99" },
                { "nf_bearer_sp", BearerWord + "\x1B SECRET99", "ECRET99" },
                { "nf_bearer_sp_T", BearerWord + "\x1B TSECRET99", "SECRET99" },
                { "nf_v1_quote", "v1=\x1B\"0123456789abcdef\"", "123456789abcdef" },
                { "nf_v1_space", "v1=\x1B 0123456789abcdef", "123456789abcdef" },

                // Bare-ESC + inner-CSI re-fusion
                { "refuse_hmac_sgr", "HMAC-SHA\x1B\x1B[0m[256 mykey:SECRET99", "SECRET99" },
                { "refuse_hmac_K", "HMAC-SHA\x1B\x1B[K[256 mykey:SECRET99", "SECRET99" },
                { "refuse_bearer", "Bea\x1B\x1B[0m[rer SECRET99", "SECRET99" },
                { "refuse_basic", "Ba\x1B\x1B[0m[sic SECRET99", "SECRET99" },
                { "refuse_v1", "v\x1B\x1B[0m[1=0123456789abcdef", "0123456789abcdef" },
                { "refuse_sk", "sk_t\x1B\x1B[0m[est_SECRET99", "SECRET99" },

                // 2-byte ESC & DCS/APC control strings & post-strip decoded splice
                { "esc2_v1_eq", "v1\x1B=0123456789abcdef", "0123456789abcdef" },
                { "esc2_bearer_colon", BearerWord + "\x1B:SECRET99", "SECRET99" },
                { "esc2_v1_8", "v1=01234567\u001B89abcdef", "01234567" },
                { "esc2_skM", "\x1Bs\x1Bk\x1BM_test_SECRET99", "SECRET99" },
                { "dcs_v1", "v\x1BP1\x1B\\ =0123456789abcdef0123456789abcdef", "0123456789abcdef" },
                { "apc_sk", "\x1B[s\x1B[k\x1B[K\x1B_test_SECRET99\x1B\\", "SECRET99" },
                { "post_strip_splice", "s\x1B[31m%1\x1B[31mb[31mk_test_REALSECRET999", "REALSECRET999" },
            };
        }

        [Theory]
        [MemberData(nameof(Wave53HostilePayloads))]
        public void Wave53HostilePayloads_RedactCleanlyInBothRedactAndSanitize(
            string label,
            string payload,
            string forbiddenFragment)
        {
            var red = PaymosRedactor.RedactSecrets(payload);
            var disp = PaymosRedactor.SanitizeForDisplay(payload);

            Assert.DoesNotContain(forbiddenFragment, red, StringComparison.Ordinal);
            Assert.Contains(PaymosRedactor.Redacted, red, StringComparison.Ordinal);
            Assert.Equal(red, PaymosRedactor.RedactSecrets(red));

            Assert.DoesNotContain(forbiddenFragment, disp, StringComparison.Ordinal);
            Assert.Contains(PaymosRedactor.Redacted, disp, StringComparison.Ordinal);
            Assert.DoesNotContain("\x1B", disp, StringComparison.Ordinal);
            Assert.Equal(disp, PaymosRedactor.SanitizeForDisplay(disp));
            Assert.NotNull(label);
        }

        [Fact]
        public void ExplicitSecretAcrossNfEscAndDepthBombs_FailClosed()
        {
            var nfOut = PaymosRedactor.RedactSecrets("my\x1B-Secret99", new[] { "my-Secret99" });
            Assert.DoesNotContain("ecret99", nfOut, StringComparison.Ordinal);
            Assert.Contains(PaymosRedactor.Redacted, nfOut, StringComparison.Ordinal);

            // >6 nested percent-decode passes must fail closed to [REDACTED]
            Assert.Equal(PaymosRedactor.Redacted, PaymosRedactor.RedactSecrets("%2525252525252561"));
            Assert.Equal(PaymosRedactor.Redacted, PaymosRedactor.SanitizeForDisplay("%2525252525252561"));

            // SGR around secret preserves SGR wrapper cleanly
            Assert.Equal("\x1B[31m[REDACTED]\x1B[0m done", PaymosRedactor.RedactSecrets("\x1B[31msk_test_SECRET99\x1B[0m done"));
            Assert.Equal("[REDACTED] done", PaymosRedactor.SanitizeForDisplay("\x1B[31msk_test_SECRET99\x1B[0m done"));
        }

        [Fact]
        public void ZeroFalsePositives_PreservesBenignKeysChallengesAnsiAndProse()
        {
            var benignInputs = new[]
            {
                "pk_test_****",
                "pk_test_\x1B[K****",
                "pk_test_\x1B[31m****\x1B[0m",
                "key pk_test_****cdef ok",
                "WWW-Authenticate: Basic realm=\"Paymos\"",
                "WWW-Authenticate: Basic realm = \"Paymos\"",
                "WWW-Authenticate: Basic realm = Paymos",
                "Proxy-Authenticate: Basic realm = \"Paymos\"",
                "Proxy-Authenticate: " + BearerWord + " error=\"invalid_token\"",
                "{\"WWW-Authenticate\":\"Basic realm = \\\"Paymos\\\"\"}",
                "WWW-Authenticate: Basic \x1B[Krealm = \"Paymos\"",
                "\x1B[31mHello World\x1B[0m",
                "v1\":0123456789abcdef \x1B[0m",
                "v1=0123456789abcde\x1B[0m",
                "{\"v1\":\"short\"}",
                "Basic setup = done",
                BearerWord + " token = ok",
                BearerWord + " \x1B[31mtoken\x1B[0m",
                "Übung Straße 😀 Привет 支付 order=42",
                "inv_orders_live_1",
                "orders_live_1",
                "task_live_1",
            };

            foreach (var benign in benignInputs)
            {
                Assert.Equal(benign, PaymosRedactor.RedactSecrets(benign));
            }

            Assert.Equal("Hello World", PaymosRedactor.SanitizeForDisplay("\x1B[31mHello World\x1B[0m"));
            Assert.Equal("pk_test_****", PaymosRedactor.SanitizeForDisplay("pk_test_\x1B[K****"));
            Assert.Equal("****", PaymosRedactor.MaskKey("supersecret1234"));
            Assert.Equal("pk_test_****", PaymosRedactor.MaskKey("pk_test_demo123"));
            Assert.Equal("(not configured)", PaymosRedactor.MaskKey(""));
            Assert.Equal("(invalid)", PaymosRedactor.MaskKey("pk_test_\n"));
        }

        [Fact]
        public void LinearTimingBenchmarks_StayStrictlyBounded()
        {
            // Warm JIT
            _ = PaymosRedactor.RedactSecrets("sk_test_warm123 \x1B[31mok\x1B[0m");

            // 1) 64K backslashes + "n"
            var bs64k = new string('\\', 64_000) + "n";
            var sw = Stopwatch.StartNew();
            var bsOut = PaymosRedactor.RedactSecrets(bs64k);
            sw.Stop();
            Assert.Equal(64_001, bsOut.Length);
            _output.WriteLine($"BENCH 64K_backslashes: {sw.Elapsed.TotalMilliseconds:F2} ms");
            Assert.True(sw.ElapsedMilliseconds < 250, $"64K backslashes took {sw.ElapsedMilliseconds}ms");

            // 2) 1 MiB CSI floods (SGR, erase, aborted CSI)
            var floods = new[]
            {
                ("sgr_1mib", string.Concat(System.Linq.Enumerable.Repeat("\u001B[31m", 210_000))),
                ("erase_1mib", string.Concat(System.Linq.Enumerable.Repeat("\u001B[J", 350_000))),
                ("aborted_1mib", string.Concat(System.Linq.Enumerable.Repeat("\u001B[", 524_288))),
            };

            foreach (var (name, flood) in floods)
            {
                sw.Restart();
                var outFlood = PaymosRedactor.RedactSecrets(flood);
                sw.Stop();
                Assert.Equal(flood.Length, outFlood.Length);
                _output.WriteLine($"BENCH {name}: {sw.Elapsed.TotalMilliseconds:F2} ms");
                Assert.True(sw.ElapsedMilliseconds < 500, $"1 MiB CSI flood {name} took {sw.ElapsedMilliseconds}ms");
            }

            // 3) Bearer: x 50K + trailing secret
            var bearer50k = string.Concat(System.Linq.Enumerable.Repeat(BearerWord + ":", 50_000)) + " REALTOKEN99";
            sw.Restart();
            var bearerOut = PaymosRedactor.RedactSecrets(bearer50k);
            sw.Stop();
            Assert.DoesNotContain("REALTOKEN99", bearerOut, StringComparison.Ordinal);
            _output.WriteLine($"BENCH bearer_50k: {sw.Elapsed.TotalMilliseconds:F2} ms");
            Assert.True(sw.ElapsedMilliseconds < 250, $"Bearer: x 50K took {sw.ElapsedMilliseconds}ms");

            // 4) v1= + 32K spaces + Z
            var v1Spaces = "v1=" + new string(' ', 32_000) + "Z";
            sw.Restart();
            Assert.Equal(v1Spaces, PaymosRedactor.RedactSecrets(v1Spaces));
            sw.Stop();
            _output.WriteLine($"BENCH v1_32k_spaces: {sw.Elapsed.TotalMilliseconds:F2} ms");
            Assert.True(sw.ElapsedMilliseconds < 100, $"v1= + 32K spaces took {sw.ElapsedMilliseconds}ms");

            // 5) Authorization:Basic:a. x 800 + "a" + 8K spaces + "="
            var bwsStress = string.Concat(System.Linq.Enumerable.Repeat("Authorization:Basic:a.", 800))
                + "a" + new string(' ', 8_000) + "=";
            sw.Restart();
            _ = PaymosRedactor.RedactSecrets(bwsStress);
            sw.Stop();
            _output.WriteLine($"BENCH auth_bws_stress: {sw.Elapsed.TotalMilliseconds:F2} ms");
            Assert.True(sw.ElapsedMilliseconds < 100, $"Auth BWS stress took {sw.ElapsedMilliseconds}ms");
        }

        [Fact]
        public void ValidateApiSecret_AcceptsOnlySkPrefixesNeverRsOrWgt()
        {
            Assert.Equal(PaymosKeyEnvironment.Sandbox, PaymosRedactor.ValidateApiSecret("sk_test_demo"));
            Assert.Equal(PaymosKeyEnvironment.Live, PaymosRedactor.ValidateApiSecret("sk_live_demo"));

            foreach (var bad in new[] { "rs_live_demo", "rs_test_demo", "wgt_demo", "pk_test_demo" })
            {
                Assert.Throws<PaymosConfigurationException>(() => PaymosRedactor.ValidateApiSecret(bad));
            }
        }
    }
}
