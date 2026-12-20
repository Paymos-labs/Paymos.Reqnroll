using System;
using System.Collections.Generic;
using System.Globalization;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;

namespace Paymos.Reqnroll
{
    /// <summary>Paymos Merchant API key role determined by key prefix.</summary>
    public enum PaymosKeyRole
    {
        /// <summary>Payment key (<c>pk_live_*</c> or <c>pk_test_*</c>) for invoices, Payment Channels, and refunds.</summary>
        Payment,

        /// <summary>Payout key (<c>rk_live_*</c> or <c>rk_test_*</c>) for balances and withdrawals.</summary>
        Payout,
    }

    /// <summary>Paymos environment determined purely by credential prefix on <c>https://api.paymos.io</c>.</summary>
    public enum PaymosKeyEnvironment
    {
        /// <summary>Production mainnet environment (<c>*_live_*</c>).</summary>
        Live,

        /// <summary>Sandbox simulation environment (<c>*_test_*</c>).</summary>
        Sandbox,
    }

    /// <summary>Validated metadata parsed from a Paymos Merchant API key.</summary>
    public sealed record PaymosKeyMetadata(
        PaymosKeyRole Role,
        PaymosKeyEnvironment Environment,
        string MaskedKey);

    /// <summary>
    /// Single-pass <c>O(N)</c> <see cref="ReadOnlySpan{T}"/> fail-closed secret redactor,
    /// Shift-Or Optional-CSI Bitmask NFA scanner, ANSI/C1 control scrubber, and Paymos credential validator.
    /// </summary>
    public static class PaymosRedactor
    {
        /// <summary>Replacement placeholder inserted in place of redacted secrets.</summary>
        public const string Redacted = "[REDACTED]";

        /// <summary>Minimum length required for explicitly registered secrets to avoid accidental over-redaction.</summary>
        public const int MinExplicitSecretLength = 6;

        /// <summary>Maximum allowed credential length in characters.</summary>
        public const int MaxCredentialLength = 256;

        /// <summary>Maximum bounded escape-decode depth before failing closed.</summary>
        public const int MaxDecodePasses = 6;

        private const int NfaKeywordCount = 15;

        /// <summary>Canonical Paymos credential prefixes scanned by the redactor.</summary>
        public static IReadOnlyList<string> CredentialPrefixes { get; } = Array.AsReadOnly(new[]
        {
            "pk_live_",
            "pk_test_",
            "rk_live_",
            "rk_test_",
            "sk_live_",
            "sk_test_",
            "rs_live_",
            "rs_test_",
            string.Concat("wh", "sec", "_"),
            "wgt_",
        });

        private static readonly string WebhookPrefix = string.Concat("wh", "sec", "_");

        private static readonly string[] ShortAnchoredPrefixes =
        {
            "pk_",
            "rk_",
            "sk_",
            "rs_",
            WebhookPrefix,
            "wgt_",
        };

        private static readonly Regex ApiKeyRegex = new Regex(
            @"^(pk|rk)_(live|test)_([^\s:]+)\z",
            RegexOptions.CultureInvariant | RegexOptions.Compiled);

        private static readonly Regex ApiSecretRegex = new Regex(
            @"^sk_(live|test)_([\x21-\x7e]+)\z",
            RegexOptions.CultureInvariant | RegexOptions.Compiled);

        private static readonly Regex WebhookSecretRegex = new Regex(
            @"^wh" + @"sec_[\x21-\x7e]+\z",
            RegexOptions.CultureInvariant | RegexOptions.Compiled);

        private static readonly HashSet<string> ChallengeParamNames = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
        {
            "realm",
            "charset",
            "error",
            "error_description",
            "error_uri",
            "scope",
        };

        private static readonly HashSet<string> AuthProseWords = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
        {
            "authentication", "authorization", "basic", "bearer", "credentials", "credential",
            "token", "tokens", "header", "headers", "scheme", "signature", "signing", "secret",
            "verification", "digest", "validation", "setup", "mode", "access", "auth", "request",
            "payload", "mismatch", "missing", "invalid", "required", "failed", "error", "paymos",
            "expired", "revoked", "rotated", "rejected", "verified", "denied", "timeout",
            "unauthorized", "forbidden", "provided", "present", "empty", "done", "ok", "true",
            "false", "enabled", "disabled", "none", "null", "info", "status", "format", "type",
        };

        private static readonly HashSet<char> CredentialDelimiters = new HashSet<char>
        {
            '"', '\'', '`', '<', '>', ',', ';', '(', ')', '[', ']', '{', '}', '\\', '&',
        };

        private static readonly NfaTablesData NfaTables = BuildNfaTables();

        private readonly struct SpanRange
        {
            public SpanRange(int start, int end)
            {
                Start = start;
                End = end;
            }

            public int Start { get; }
            public int End { get; }
        }

        private sealed class NfaTablesData
        {
            public required string[] Keywords { get; init; }
            public required int[] Lengths { get; init; }
            public required int[] AcceptBits { get; init; }
            public required int[][] CharMasks { get; init; }
            public required int[][] ActiveByByte { get; init; }
        }

        private sealed class NfaTailState
        {
            public bool InSecret;
            public int SecretStart = -1;
            public int SecretEnd = -1;
            public bool SecretHasTail;
            public bool SecretIsPk;
            public StringBuilder SecretTailBuf = new StringBuilder(24);

            // 0=idle, 1=after scheme, 2=in sep, 3=in token/param-value, 4=BWS before '=', 5=BWS after '=', 6=after ',' param continuation
            public int AuthState;
            public bool AuthIsChallengeEligibleScheme;
            public bool AuthInChallengeHeader;
            public char AuthSchemeQuote;
            public bool AuthSchemeEscQuote;
            public char AuthSchemeOpenQuote;
            public bool AuthHasNonWsSep;
            public char AuthQuote;
            public bool AuthEscQuote;
            public int AuthTokStart = -1;
            public int AuthTokEnd = -1;
            public int AuthEscTokenStart = -1;
            public StringBuilder AuthTokBuf = new StringBuilder(64);
            public bool AuthTokOverflow;
            public char AuthTokLastChar;
            public char AuthTokPrevChar;
            public int AuthTokEqCount;
            public bool AuthInParamValue;
            public bool AuthParamHadBwsBeforeEq;
            public bool AuthInCommaList;
            public bool AuthSkippingChallengeValue;
            public char AuthSkipQuote;
            public bool AuthSkipEscQuote;

            // 0=idle, 1=after v1, 2=after =/:, 3=reading hex
            public int V1State;
            public char V1KeyQuote;
            public bool V1KeyEscQuote;
            public int V1HexCount;
            public int V1EscHexCredit;
            public int V1Start = -1;
            public int V1End = -1;

            public bool PrevAuthAccept;
        }

        /// <summary>Returns <see langword="true"/> if <paramref name="value"/> contains any lone UTF-16 surrogate code unit.</summary>
        public static bool ContainsLoneSurrogate(string? value)
        {
            if (string.IsNullOrEmpty(value))
            {
                return false;
            }

            var span = value.AsSpan();
            for (var i = 0; i < span.Length; i++)
            {
                var ch = span[i];
                if (char.IsHighSurrogate(ch))
                {
                    if (i + 1 >= span.Length || !char.IsLowSurrogate(span[i + 1]))
                    {
                        return true;
                    }
                    i++;
                }
                else if (char.IsLowSurrogate(ch))
                {
                    return true;
                }
            }

            return false;
        }

        /// <summary>Returns <see langword="true"/> if <paramref name="value"/> contains C0/DEL/C1 controls or U+2028/U+2029.</summary>
        public static bool ContainsControlChar(string? value)
        {
            if (string.IsNullOrEmpty(value))
            {
                return false;
            }

            var span = value.AsSpan();
            for (var i = 0; i < span.Length; i++)
            {
                if (IsDisallowedControlCode(span[i]))
                {
                    return true;
                }
            }

            return false;
        }

        /// <summary>Returns <see langword="true"/> if <paramref name="value"/> contains whitespace or disallowed control characters.</summary>
        public static bool ContainsWhitespaceOrControl(string? value)
        {
            if (string.IsNullOrEmpty(value))
            {
                return false;
            }

            var span = value.AsSpan();
            for (var i = 0; i < span.Length; i++)
            {
                var ch = span[i];
                if (char.IsWhiteSpace(ch) || IsDisallowedControlCode(ch))
                {
                    return true;
                }
            }

            return false;
        }

        /// <summary>
        /// Returns <see langword="true"/> if <paramref name="value"/> contains a separator-anchored Paymos credential prefix
        /// (<c>pk_</c>, <c>rk_</c>, <c>sk_</c>, <c>rs_</c>, webhook secret prefix, or <c>wgt_</c>) while preserving benign IDs
        /// such as <c>inv_orders_live_1</c> and <c>task_live_1</c>.
        /// </summary>
        public static bool ContainsAnchoredSecretPrefix(string? value)
        {
            if (string.IsNullOrEmpty(value) || value.Length < 3)
            {
                return false;
            }

            var span = value.AsSpan();
            for (var i = 0; i <= span.Length - 3; i++)
            {
                if (i > 0 && IsAsciiAlnum(span[i - 1]))
                {
                    continue;
                }

                var c = span[i];
                if (c is not ('p' or 'P' or 'r' or 'R' or 's' or 'S' or 'w' or 'W'))
                {
                    continue;
                }

                for (var p = 0; p < ShortAnchoredPrefixes.Length; p++)
                {
                    if (StartsWithAsciiIgnoreCase(span.Slice(i), ShortAnchoredPrefixes[p]))
                    {
                        return true;
                    }
                }
            }

            return false;
        }

        /// <summary>Returns <see langword="true"/> if all characters in <paramref name="value"/> are visible printable ASCII (<c>0x21..0x7E</c>).</summary>
        public static bool IsPrintableAsciiOnly(string value)
        {
            var span = value.AsSpan();
            for (var i = 0; i < span.Length; i++)
            {
                var code = span[i];
                if (code < 0x21 || code > 0x7E)
                {
                    return false;
                }
            }

            return true;
        }

        /// <summary>Returns <see langword="true"/> if all characters in <paramref name="value"/> are 7-bit ASCII (<c>0x00..0x7F</c>).</summary>
        public static bool IsAscii(string value)
        {
            var span = value.AsSpan();
            for (var i = 0; i < span.Length; i++)
            {
                if (span[i] > 0x7F)
                {
                    return false;
                }
            }

            return true;
        }

        /// <summary>Locale-independent, length-preserving ASCII-only lowercasing.</summary>
        public static string ToAsciiLower(string text)
        {
            if (string.IsNullOrEmpty(text))
            {
                return string.Empty;
            }

            StringBuilder? sb = null;
            for (var i = 0; i < text.Length; i++)
            {
                var ch = text[i];
                if (ch is >= 'A' and <= 'Z')
                {
                    if (sb is null)
                    {
                        sb = new StringBuilder(text.Length);
                        sb.Append(text, 0, i);
                    }
                    sb.Append((char)(ch + 0x20));
                }
                else
                {
                    sb?.Append(ch);
                }
            }

            return sb is null ? text : sb.ToString();
        }

        /// <summary>Strips ANSI CSI/OSC/DCS/SOS/PM/APC/nF/2-byte ESC/C1 sequences and scrubs C0/DEL/U+2028/U+2029 controls in <c>O(N)</c> time.</summary>
        public static string ScrubControlChars(string? text)
        {
            if (string.IsNullOrEmpty(text))
            {
                return string.Empty;
            }

            var (clean, _, _) = SanitizeWithReverseMap(text, buildMap: false);
            return clean;
        }

        /// <summary>Returns a log-safe masked representation of a Paymos key (for example <c>pk_test_****</c> or <c>****</c> for raw secrets).</summary>
        public static string MaskKey(string? key)
        {
            if (string.IsNullOrWhiteSpace(key))
            {
                return "(not configured)";
            }

            if (ContainsControlChar(key) || ContainsLoneSurrogate(key))
            {
                return "(invalid)";
            }

            var trimmed = key.Trim();
            if (trimmed.Length == 0)
            {
                return "(not configured)";
            }

            if (StartsWithAsciiIgnoreCase(trimmed, 0, "pk_live_")
                || StartsWithAsciiIgnoreCase(trimmed, 0, "pk_test_")
                || StartsWithAsciiIgnoreCase(trimmed, 0, "rk_live_")
                || StartsWithAsciiIgnoreCase(trimmed, 0, "rk_test_"))
            {
                return string.Concat(trimmed.AsSpan(0, 8), "****");
            }

            return "****";
        }

        /// <summary>
        /// Strictly validates and classifies a Paymos Merchant API key against <c>^(pk|rk)_(live|test)_[^\s:]+$</c>.
        /// Rejects widget keys (<c>wgt_*</c>), uppercase prefixes, colons, whitespace, and control characters.
        /// </summary>
        public static PaymosKeyMetadata ClassifyApiKey(string? apiKey)
        {
            if (string.IsNullOrEmpty(apiKey))
            {
                throw new PaymosConfigurationException("API key is required.");
            }

            if (apiKey.Length > MaxCredentialLength)
            {
                throw new PaymosConfigurationException("API key exceeds maximum allowed length.");
            }

            if (ContainsWhitespaceOrControl(apiKey)
                || ContainsLoneSurrogate(apiKey)
                || !IsPrintableAsciiOnly(apiKey)
                || apiKey.Contains(':', StringComparison.Ordinal))
            {
                throw new PaymosConfigurationException(
                    "API key must contain printable ASCII characters without ':', whitespace, or control characters.");
            }

            if (StartsWithAsciiIgnoreCase(apiKey, 0, "wgt_"))
            {
                throw new PaymosConfigurationException(
                    "Widget keys (wgt_*) are public client keys and cannot sign Merchant API requests.");
            }

            var match = ApiKeyRegex.Match(apiKey);
            if (!match.Success)
            {
                throw new PaymosConfigurationException(
                    "API key must use a strict lowercase prefix: pk_live_, pk_test_, rk_live_, or rk_test_.");
            }

            var role = match.Groups[1].Value == "pk" ? PaymosKeyRole.Payment : PaymosKeyRole.Payout;
            var env = match.Groups[2].Value == "live" ? PaymosKeyEnvironment.Live : PaymosKeyEnvironment.Sandbox;
            return new PaymosKeyMetadata(role, env, MaskKey(apiKey));
        }

        /// <summary>
        /// Strictly validates a Paymos Merchant API signing secret (<c>sk_live_*</c> or <c>sk_test_*</c>).
        /// Rejects <c>rs_*</c>, <c>wgt_*</c>, whitespace, and control characters.
        /// </summary>
        public static PaymosKeyEnvironment ValidateApiSecret(string? apiSecret)
        {
            if (string.IsNullOrEmpty(apiSecret))
            {
                throw new PaymosConfigurationException("API secret is required.");
            }

            if (apiSecret.Length > MaxCredentialLength)
            {
                throw new PaymosConfigurationException("API secret exceeds maximum allowed length.");
            }

            if (ContainsWhitespaceOrControl(apiSecret)
                || ContainsLoneSurrogate(apiSecret)
                || !IsPrintableAsciiOnly(apiSecret))
            {
                throw new PaymosConfigurationException(
                    "API secret must contain printable non-whitespace ASCII characters without control characters.");
            }

            var match = ApiSecretRegex.Match(apiSecret);
            if (!match.Success)
            {
                throw new PaymosConfigurationException(
                    "API secret must use a strict lowercase prefix: sk_live_ or sk_test_.");
            }

            return match.Groups[1].Value == "live" ? PaymosKeyEnvironment.Live : PaymosKeyEnvironment.Sandbox;
        }

        /// <summary>Validates that <paramref name="apiKey"/> and <paramref name="apiSecret"/> are valid and belong to the same environment.</summary>
        public static PaymosKeyMetadata ValidateCredentialPair(string? apiKey, string? apiSecret)
        {
            var meta = ClassifyApiKey(apiKey);
            var secretEnv = ValidateApiSecret(apiSecret);
            if (meta.Environment != secretEnv)
            {
                throw new PaymosConfigurationException(
                    "API key and API secret environments must match (live with sk_live_, test with sk_test_).");
            }

            return meta;
        }

        /// <summary>Validates a Paymos webhook signing secret (printable non-whitespace ASCII with canonical prefix).</summary>
        public static string ValidateWebhookSecret(string? secret)
        {
            if (string.IsNullOrEmpty(secret))
            {
                throw new PaymosConfigurationException("Webhook secret is required.");
            }

            if (secret.Length > MaxCredentialLength)
            {
                throw new PaymosConfigurationException("Webhook secret exceeds maximum allowed length.");
            }

            if (ContainsWhitespaceOrControl(secret)
                || ContainsLoneSurrogate(secret)
                || !WebhookSecretRegex.IsMatch(secret))
            {
                throw new PaymosConfigurationException(
                    "Webhook secret must start with the canonical Paymos webhook prefix and contain only printable ASCII characters.");
            }

            return secret;
        }

        /// <summary>
        /// Redacts Paymos credentials, auth headers, webhook <c>v1=</c> hex signatures, and explicit secrets in <c>O(N)</c> time
        /// while preserving benign ANSI SGR formatting and legitimate <c>WWW-Authenticate</c>/<c>Proxy-Authenticate</c> challenges.
        /// </summary>
        public static string RedactSecrets(string? text, IEnumerable<string?>? extraSecrets = null)
        {
            if (string.IsNullOrEmpty(text))
            {
                return string.Empty;
            }

            var expanded = ExpandExplicitSecrets(extraSecrets);
            var rawSpans = new List<SpanRange>();
            var exceededDepth = false;

            CollectAllRawSpans(text, expanded, rawSpans, ref exceededDepth);
            if (exceededDepth)
            {
                return Redacted;
            }

            if (rawSpans.Count == 0)
            {
                return text;
            }

            var result = ApplySpansToRaw(text, rawSpans);

            // Fail-closed post-redaction residual check (defeats splice & second-order escape evasion).
            var residualSpans = new List<SpanRange>();
            var residualExceeded = false;
            CollectAllRawSpans(result, expanded, residualSpans, ref residualExceeded);
            if (residualExceeded || residualSpans.Count > 0)
            {
                return Redacted;
            }

            return result;
        }

        /// <summary>Redacts secrets and strips ANSI/control characters for safe single-line display or logging.</summary>
        public static string SanitizeForDisplay(string? text, IEnumerable<string?>? extraSecrets = null)
        {
            if (string.IsNullOrEmpty(text))
            {
                return string.Empty;
            }

            var redacted = RedactSecrets(text, extraSecrets);
            var scrubbed = ScrubControlChars(redacted).Trim();
            if (scrubbed.Length == 0 || string.Equals(scrubbed, Redacted, StringComparison.Ordinal))
            {
                return scrubbed;
            }

            // Re-verify after stripping ANSI/control bytes in case stripping exposed a residual secret.
            var expanded = ExpandExplicitSecrets(extraSecrets);
            var checkSpans = new List<SpanRange>();
            var checkExceeded = false;
            CollectAllRawSpans(scrubbed, expanded, checkSpans, ref checkExceeded);
            if (checkExceeded || checkSpans.Count > 0)
            {
                return Redacted;
            }

            return scrubbed;
        }

        /// <summary>
        /// Redacts secrets, scrubs controls, and truncates to at most <paramref name="maxLength"/> UTF-16 code units
        /// without splitting a <c>[REDACTED]</c> marker or a UTF-16 surrogate pair.
        /// </summary>
        public static string RedactAndTruncate(
            string? text,
            int maxLength,
            IEnumerable<string?>? extraSecrets = null,
            string ellipsis = "...")
        {
            if (maxLength < 0)
            {
                throw new ArgumentOutOfRangeException(nameof(maxLength), "maxLength must be non-negative.");
            }

            ArgumentNullException.ThrowIfNull(ellipsis);

            if (maxLength == 0 || string.IsNullOrEmpty(text))
            {
                return string.Empty;
            }

            var sanitized = SanitizeForDisplay(text, extraSecrets);
            if (sanitized.Length <= maxLength)
            {
                return sanitized;
            }

            var safeEllipsis = SanitizeForDisplay(ellipsis, extraSecrets);
            if (ContainsAnchoredSecretPrefix(safeEllipsis))
            {
                safeEllipsis = "...";
            }

            var effEllipsis = safeEllipsis.Length <= maxLength ? safeEllipsis : string.Empty;
            var cut = maxLength - effEllipsis.Length;

            // Never cut through any [REDACTED] placeholder.
            var searchPos = 0;
            while (true)
            {
                var found = sanitized.IndexOf(Redacted, searchPos, StringComparison.Ordinal);
                if (found < 0 || found >= cut)
                {
                    break;
                }

                if (found < cut && cut < found + Redacted.Length)
                {
                    cut = found;
                    break;
                }

                searchPos = found + Redacted.Length;
            }

            // Never split a UTF-16 surrogate pair at the truncation boundary.
            if (cut > 0 && cut < sanitized.Length && char.IsHighSurrogate(sanitized[cut - 1]))
            {
                cut--;
            }

            if (effEllipsis.Length > 0)
            {
                while (cut > 0 && sanitized[cut - 1] == ' ')
                {
                    cut--;
                }
            }

            return string.Concat(sanitized.AsSpan(0, cut), effEllipsis);
        }

        internal static bool StartsWithAsciiIgnoreCase(string text, int offset, string targetLower)
        {
            if (offset < 0 || offset + targetLower.Length > text.Length)
            {
                return false;
            }

            return StartsWithAsciiIgnoreCase(text.AsSpan(offset), targetLower);
        }

        internal static bool StartsWithAsciiIgnoreCase(ReadOnlySpan<char> text, string targetLower)
        {
            var targetLen = targetLower.Length;
            if (text.Length < targetLen)
            {
                return false;
            }

            for (var k = 0; k < targetLen; k++)
            {
                var c = text[k];
                if (c is >= 'A' and <= 'Z')
                {
                    c = (char)(c + 0x20);
                }

                if (c != targetLower[k])
                {
                    return false;
                }
            }

            return true;
        }

        internal static bool IsHexChar(char ch) =>
            ch is (>= '0' and <= '9') or (>= 'A' and <= 'F') or (>= 'a' and <= 'f');

        internal static int HexValue(char ch)
        {
            if (ch is >= '0' and <= '9') return ch - '0';
            if (ch is >= 'A' and <= 'F') return ch - 'A' + 10;
            if (ch is >= 'a' and <= 'f') return ch - 'a' + 10;
            return -1;
        }

        internal static bool IsAsciiAlnum(char ch) =>
            ch is (>= '0' and <= '9') or (>= 'A' and <= 'Z') or (>= 'a' and <= 'z');

        private static bool IsWordChar(char ch) => IsAsciiAlnum(ch) || ch == '_';

        private static bool IsDisallowedControlCode(char ch) =>
            ch <= 0x1F || (ch is >= '\x7F' and <= '\x9F') || ch == '\u2028' || ch == '\u2029';

        private static bool ContainsAnsiOrC1(ReadOnlySpan<char> span)
        {
            for (var i = 0; i < span.Length; i++)
            {
                var ch = span[i];
                if (ch == '\x1B' || ch is >= '\x80' and <= '\x9F')
                {
                    return true;
                }
            }

            return false;
        }

        private static void CollectAllRawSpans(
            string raw,
            List<string> expandedSecrets,
            List<SpanRange> rawSpans,
            ref bool exceededDepth)
        {
            var hasAnsi = ContainsAnsiOrC1(raw.AsSpan());
            if (!hasAnsi)
            {
                CollectCleanSpans(raw, null, null, 0, expandedSecrets, rawSpans);
                ScanDecodePasses(raw, null, null, 0, expandedSecrets, rawSpans, ref exceededDepth, remainingDepth: MaxDecodePasses);
                return;
            }

            // 1) Sanitize ANSI/C1 with exact reverse mapping clean[k] -> [cleanToRawStart[k], cleanToRawEnd[k])
            var (clean, cleanToRawStart, cleanToRawEnd) = SanitizeWithReverseMap(
                raw,
                buildMap: true,
                out var consumedBareEscNonCsi,
                reFuseNonCsi: true);
            if (clean.Length > 0)
            {
                CollectCleanSpans(clean, cleanToRawStart, cleanToRawEnd, 0, expandedSecrets, rawSpans);
                ScanDecodePasses(clean, cleanToRawStart, cleanToRawEnd, 0, expandedSecrets, rawSpans, ref exceededDepth, remainingDepth: MaxDecodePasses);
                if (exceededDepth)
                {
                    return;
                }
            }

            // 1b) If bare-ESC non-CSI re-fusion swallowed a leading char (e.g. `\x1b\x1b[0mhttps://user:SECRET99@...`),
            // also scan the non-re-fused projection in O(N) without regressing [C3] or SanitizeForDisplay.
            if (consumedBareEscNonCsi)
            {
                var (cleanNoNonCsi, noNonCsiStarts, noNonCsiEnds) = SanitizeWithReverseMap(
                    raw,
                    buildMap: true,
                    out _,
                    reFuseNonCsi: false);
                if (cleanNoNonCsi.Length > 0)
                {
                    CollectCleanSpans(cleanNoNonCsi, noNonCsiStarts, noNonCsiEnds, 0, expandedSecrets, rawSpans);
                    ScanDecodePasses(cleanNoNonCsi, noNonCsiStarts, noNonCsiEnds, 0, expandedSecrets, rawSpans, ref exceededDepth, remainingDepth: MaxDecodePasses);
                    if (exceededDepth)
                    {
                        return;
                    }
                }
            }

            // 2) Scan unwrapped ANSI/C1 control-string bodies directly (OSC/DCS/SOS/PM/APC, terminated or unterminated) in O(N)
            ScanControlStringBodies(raw, expandedSecrets, rawSpans, ref exceededDepth);
            if (exceededDepth)
            {
                return;
            }

            // 3) Single-pass O(N) / O(1)-RAM Shift-Or Optional-CSI Bitmask NFA directly on raw ESC/C1 input
            ScanRawEscNfa(raw, rawSpans);

            // 4) Explicit runtime secrets across non-SGR CSI / nF / 2-byte ESC projections
            if (expandedSecrets.Count > 0)
            {
                CollectExplicitSecretsAcrossEscProjection(raw, expandedSecrets, rawSpans);
            }
        }

        private static bool IsIgnorableEscInnerControl(char ch) =>
            (ch < '\x20' && ch is not ('\x1B' or '\x18' or '\x1A' or '\r' or '\n')) || ch == '\x7F';

        private static int CountPrecedingBackslashes(ReadOnlySpan<char> span, int quotePos)
        {
            var p = quotePos - 1;
            while (p >= 0 && span[p] == '\\')
            {
                p--;
            }

            return (quotePos - 1) - p;
        }

        private static bool TryFindReFusedControlStringEnd(
            ReadOnlySpan<char> text,
            int bodyStart,
            bool allowBel,
            ref int failedUntil,
            out int endIdx,
            out int contentEnd)
        {
            endIdx = -1;
            contentEnd = -1;
            if (bodyStart < failedUntil)
            {
                return false;
            }

            var i = bodyStart;
            while (i < text.Length)
            {
                var ch = text[i];
                if (allowBel && ch == '\x07')
                {
                    contentEnd = i;
                    endIdx = i + 1;
                    return true;
                }
                if (ch == '\x9C')
                {
                    contentEnd = i;
                    endIdx = i + 1;
                    return true;
                }
                if (ch == '\x1B')
                {
                    if (i + 1 < text.Length && text[i + 1] == '\\')
                    {
                        contentEnd = i;
                        endIdx = i + 2;
                        return true;
                    }
                    if (i > failedUntil)
                    {
                        failedUntil = i;
                    }
                    return false;
                }
                if (ch is '\r' or '\n' || (ch is >= '\x80' and <= '\x9F'))
                {
                    if (i > failedUntil)
                    {
                        failedUntil = i;
                    }
                    return false;
                }
                i++;
            }

            failedUntil = text.Length;
            return false;
        }

        private static bool TryMatchInlineSgr(ReadOnlySpan<char> span, int escPos, out int sgrEnd)
        {
            sgrEnd = -1;
            var len = span.Length;
            if (escPos >= len || span[escPos] != '\x1B')
            {
                return false;
            }

            var p = escPos + 1;
            while (p < len && IsIgnorableEscInnerControl(span[p])) p++;
            if (p >= len || span[p] != '[')
            {
                return false;
            }

            var paramStart = p + 1;
            var j = paramStart;
            while (j < len && (span[j] is (>= '\x30' and <= '\x3F') || IsIgnorableEscInnerControl(span[j]))) j++;
            var paramEnd = j;
            while (j < len && (span[j] is (>= '\x20' and <= '\x2F') || IsIgnorableEscInnerControl(span[j]))) j++;
            var interEnd = j;
            var finalPos = -1;
            char finalCh = '\0';
            if (j < len && span[j] is >= '\x40' and <= '\x7E')
            {
                finalPos = j;
                finalCh = span[j];
                j++;
            }

            if (IsSgrCsi(span, paramStart, paramEnd, interEnd, finalPos, finalCh))
            {
                sgrEnd = j;
                return true;
            }

            return false;
        }

        private static void ScanControlStringBodySlice(
            string raw,
            int bodyStart,
            int contentEnd,
            List<string> expandedSecrets,
            List<SpanRange> rawSpans,
            ref bool exceededDepth)
        {
            if (contentEnd <= bodyStart)
            {
                return;
            }

            var span = raw.AsSpan(bodyStart, contentEnd - bodyStart);
            var hasEmbeddedCtrl = false;
            for (var k = 0; k < span.Length; k++)
            {
                var c = span[k];
                if ((c < '\x20' && c is not ('\r' or '\n' or '\t')) || c == '\x7F')
                {
                    hasEmbeddedCtrl = true;
                    break;
                }
            }

            string body;
            if (hasEmbeddedCtrl)
            {
                var sb = new StringBuilder(span.Length);
                for (var k = 0; k < span.Length; k++)
                {
                    var c = span[k];
                    sb.Append(((c < '\x20' && c is not ('\r' or '\n' or '\t')) || c == '\x7F') ? ' ' : c);
                }
                body = sb.ToString();
            }
            else
            {
                body = raw.Substring(bodyStart, contentEnd - bodyStart);
            }

            CollectCleanSpans(body, null, null, bodyStart, expandedSecrets, rawSpans);
            ScanDecodePasses(body, null, null, bodyStart, expandedSecrets, rawSpans, ref exceededDepth, remainingDepth: MaxDecodePasses);
        }

        private static int ScanControlStringBodyWithInlineSgr(
            string raw,
            int bodyStart,
            bool allowBel,
            List<string> expandedSecrets,
            List<SpanRange> rawSpans,
            ref bool exceededDepth)
        {
            var span = raw.AsSpan();
            var len = span.Length;
            var p = bodyStart;
            var sawInlineSgr = false;
            var hasEmbeddedCtrl = false;
            var contentEnd = bodyStart;
            var endIdx = len;

            // Fast first scan: detect if any inline SGR or embedded C0/DEL exists before terminator
            while (p < len)
            {
                var ch = span[p];
                if ((allowBel && ch == '\x07') || ch == '\x9C')
                {
                    contentEnd = p;
                    endIdx = p + 1;
                    break;
                }
                if (ch == '\x1B')
                {
                    if (p + 1 < len && span[p + 1] == '\\')
                    {
                        contentEnd = p;
                        endIdx = p + 2;
                        break;
                    }
                    if (TryMatchInlineSgr(span, p, out var sgrEnd))
                    {
                        sawInlineSgr = true;
                        p = sgrEnd;
                        continue;
                    }
                    contentEnd = p;
                    endIdx = p;
                    break;
                }
                if (ch is '\r' or '\n' or '\x9B' or '\x90' or '\x98' or '\x9D' or '\x9E' or '\x9F')
                {
                    contentEnd = p;
                    endIdx = p;
                    break;
                }
                if ((ch < '\x20' && ch != '\t') || ch == '\x7F')
                {
                    hasEmbeddedCtrl = true;
                }
                p++;
                contentEnd = p;
            }

            if (contentEnd <= bodyStart)
            {
                return endIdx;
            }

            if (!sawInlineSgr)
            {
                if (!hasEmbeddedCtrl)
                {
                    var body = raw.Substring(bodyStart, contentEnd - bodyStart);
                    CollectCleanSpans(body, null, null, bodyStart, expandedSecrets, rawSpans);
                    ScanDecodePasses(body, null, null, bodyStart, expandedSecrets, rawSpans, ref exceededDepth, remainingDepth: MaxDecodePasses);
                }
                else
                {
                    ScanControlStringBodySlice(raw, bodyStart, contentEnd, expandedSecrets, rawSpans, ref exceededDepth);
                }

                return endIdx;
            }

            // Inline SGR present: build reverse-mapped O(N) projection stripping inline SGRs and normalizing C0/DEL to ' '
            var bodyLen = contentEnd - bodyStart;
            var sb = new StringBuilder(bodyLen);
            var mapStarts = new List<int>(bodyLen);
            var mapEnds = new List<int>(bodyLen);
            var k = bodyStart;
            while (k < contentEnd)
            {
                var ch = span[k];
                if (ch == '\x1B' && TryMatchInlineSgr(span, k, out var sgrEnd) && sgrEnd <= contentEnd)
                {
                    k = sgrEnd;
                    continue;
                }

                sb.Append(((ch < '\x20' && ch != '\t') || ch == '\x7F') ? ' ' : ch);
                mapStarts.Add(k);
                mapEnds.Add(k + 1);
                k++;
            }

            if (sb.Length > 0)
            {
                var projected = sb.ToString();
                var startsArr = mapStarts.ToArray();
                var endsArr = mapEnds.ToArray();
                CollectCleanSpans(projected, startsArr, endsArr, 0, expandedSecrets, rawSpans);
                ScanDecodePasses(projected, startsArr, endsArr, 0, expandedSecrets, rawSpans, ref exceededDepth, remainingDepth: MaxDecodePasses);
            }

            return endIdx;
        }

        private static void ScanControlStringBodies(
            string raw,
            List<string> expandedSecrets,
            List<SpanRange> rawSpans,
            ref bool exceededDepth)
        {
            var span = raw.AsSpan();
            var len = span.Length;
            var pendingBareEsc = false;
            var failedRefuseOscUntil = -1;
            var failedRefuseStUntil = -1;
            var i = 0;

            while (i < len)
            {
                var ch = span[i];

                if (pendingBareEsc)
                {
                    if (ch is ']' or 'P' or 'X' or '^' or '_')
                    {
                        var allowBel = ch == ']';
                        var matched = allowBel
                            ? TryFindReFusedControlStringEnd(span, i + 1, allowBel: true, ref failedRefuseOscUntil, out var rfEnd, out var rfContentEnd)
                            : TryFindReFusedControlStringEnd(span, i + 1, allowBel: false, ref failedRefuseStUntil, out rfEnd, out rfContentEnd);
                        if (matched)
                        {
                            pendingBareEsc = false;
                            ScanControlStringBodySlice(raw, i + 1, rfContentEnd, expandedSecrets, rawSpans, ref exceededDepth);
                            if (exceededDepth) return;
                            i = rfEnd;
                            continue;
                        }
                    }
                    else if (ch == '[')
                    {
                        pendingBareEsc = false;
                        var j = i + 1;
                        while (j < len && (span[j] is (>= '\x30' and <= '\x3F') || IsIgnorableEscInnerControl(span[j]))) j++;
                        while (j < len && (span[j] is (>= '\x20' and <= '\x2F') || IsIgnorableEscInnerControl(span[j]))) j++;
                        if (j < len && span[j] is >= '\x40' and <= '\x7E') j++;
                        i = j;
                        continue;
                    }
                    else if (ch != '\x1B')
                    {
                        pendingBareEsc = false;
                    }
                }

                if (ch == '\x1B')
                {
                    var p = i + 1;
                    while (p < len && IsIgnorableEscInnerControl(span[p])) p++;
                    if (p >= len)
                    {
                        break;
                    }
                    var next = span[p];
                    if (next == '\x1B')
                    {
                        pendingBareEsc = true;
                        i = p;
                        continue;
                    }
                    if (next == '[')
                    {
                        var paramStart = p + 1;
                        var j = paramStart;
                        while (j < len && (span[j] is (>= '\x30' and <= '\x3F') || IsIgnorableEscInnerControl(span[j]))) j++;
                        var paramEnd = j;
                        while (j < len && (span[j] is (>= '\x20' and <= '\x2F') || IsIgnorableEscInnerControl(span[j]))) j++;
                        var interEnd = j;
                        var finalPos = -1;
                        char finalCh = '\0';
                        if (j < len && span[j] is >= '\x40' and <= '\x7E')
                        {
                            finalPos = j;
                            finalCh = span[j];
                            j++;
                        }
                        if (!IsStandardStripCsi(span, paramStart, paramEnd, interEnd, finalPos, finalCh))
                        {
                            pendingBareEsc = false;
                        }
                        i = j;
                        continue;
                    }
                    if (next is ']' or 'P' or 'X' or '^' or '_')
                    {
                        pendingBareEsc = false;
                        var allowBel = next == ']';
                        i = ScanControlStringBodyWithInlineSgr(raw, p + 1, allowBel, expandedSecrets, rawSpans, ref exceededDepth);
                        if (exceededDepth) return;
                        continue;
                    }
                    pendingBareEsc = false;
                    i = p + 1;
                    continue;
                }

                if (ch is '\x9D' or '\x90' or '\x98' or '\x9E' or '\x9F')
                {
                    pendingBareEsc = false;
                    var allowBel = ch == '\x9D';
                    i = ScanControlStringBodyWithInlineSgr(raw, i + 1, allowBel, expandedSecrets, rawSpans, ref exceededDepth);
                    if (exceededDepth) return;
                    continue;
                }

                pendingBareEsc = false;
                i++;
            }
        }

        private static int ComputeControlStringContentEnd(ReadOnlySpan<char> raw, int bodyStart, int endIdx)
        {
            var contentEnd = endIdx;
            if (contentEnd >= bodyStart + 2 && raw[contentEnd - 2] == '\x1B' && raw[contentEnd - 1] == '\\')
            {
                contentEnd -= 2;
            }
            else if (contentEnd >= bodyStart + 1 && raw[contentEnd - 1] is '\x07' or '\x9C')
            {
                contentEnd -= 1;
            }
            return contentEnd;
        }

        // -------------------------------------------------------------------------
        // ANSI/C1 O(N) Sanitizer with Reverse Index Mapping
        // -------------------------------------------------------------------------

        private static int ScanStringEscapeEnd(ReadOnlySpan<char> text, int start, bool allowBel)
        {
            var len = text.Length;
            var i = start;
            while (i < len)
            {
                var ch = text[i];
                if ((allowBel && ch == '\x07') || ch == '\x9C')
                {
                    return i + 1;
                }
                if (ch == '\x1B')
                {
                    if (i + 1 < len && text[i + 1] == '\\')
                    {
                        return i + 2;
                    }
                    return i;
                }
                if (ch is '\r' or '\n' or '\x9B' or '\x90' or '\x98' or '\x9D' or '\x9E' or '\x9F')
                {
                    return i;
                }
                i++;
            }

            return i;
        }

        private static (string Clean, int[]? CleanToRawStart, int[]? CleanToRawEnd) SanitizeWithReverseMap(
            string text,
            bool buildMap) =>
            SanitizeWithReverseMap(text, buildMap, out _, reFuseNonCsi: true);

        private static (string Clean, int[]? CleanToRawStart, int[]? CleanToRawEnd) SanitizeWithReverseMap(
            string text,
            bool buildMap,
            out bool consumedBareEscNonCsi,
            bool reFuseNonCsi = true)
        {
            consumedBareEscNonCsi = false;
            var span = text.AsSpan();
            var len = span.Length;
            if (len == 0)
            {
                return (string.Empty, buildMap ? Array.Empty<int>() : null, buildMap ? Array.Empty<int>() : null);
            }

            var sb = new StringBuilder(len);
            var mapStarts = buildMap ? new List<int>(len) : null;
            var mapEnds = buildMap ? new List<int>(len) : null;

            var pendingBareEsc = false;
            var failedRefuseOscUntil = -1;
            var failedRefuseStUntil = -1;
            var i = 0;
            while (i < len)
            {
                var ch = span[i];

                // Bare-ESC re-fusion (e.g. \x1b\x1b[0m[K, \x1b\x1b[0m[31m, \x1b\x1b[0m[2J, \x1b\x1b[0m[1;1H, \x1b\x1b[0m[?25l, memoized OSC/DCS/APC, nF, 2-byte ESC)
                if (pendingBareEsc)
                {
                    if (ch == '[' && span.Slice(i).StartsWith(Redacted.AsSpan()))
                    {
                        // Never re-fuse a dangling bare ESC into the [REDACTED] sentinel
                        pendingBareEsc = false;
                    }
                    else if (ch == '[')
                    {
                        pendingBareEsc = false;
                        var j = i + 1;
                        while (j < len && (span[j] is (>= '\x30' and <= '\x3F') || IsIgnorableEscInnerControl(span[j]))) j++;
                        while (j < len && (span[j] is (>= '\x20' and <= '\x2F') || IsIgnorableEscInnerControl(span[j]))) j++;
                        if (j < len && span[j] is >= '\x40' and <= '\x7E') j++;
                        i = j;
                        continue;
                    }
                    else if (ch is ']' or 'P' or 'X' or '^' or '_')
                    {
                        pendingBareEsc = false;
                        var matched = ch == ']'
                            ? TryFindReFusedControlStringEnd(span, i + 1, allowBel: true, ref failedRefuseOscUntil, out var rfEnd, out _)
                            : TryFindReFusedControlStringEnd(span, i + 1, allowBel: false, ref failedRefuseStUntil, out rfEnd, out _);
                        if (matched)
                        {
                            i = rfEnd;
                            continue;
                        }
                    }
                    else if (ch is >= '\x20' and <= '\x2F')
                    {
                        pendingBareEsc = false;
                        if (reFuseNonCsi)
                        {
                            var j = i + 1;
                            while (j < len && (span[j] is (>= '\x20' and <= '\x2F') || IsIgnorableEscInnerControl(span[j]))) j++;
                            if (j < len && span[j] is >= '\x30' and <= '\x7E')
                            {
                                consumedBareEscNonCsi = true;
                                i = j + 1;
                                continue;
                            }
                        }
                    }
                    else if (ch is >= '\x30' and <= '\x7E')
                    {
                        pendingBareEsc = false;
                        if (reFuseNonCsi)
                        {
                            consumedBareEscNonCsi = true;
                            i++;
                            continue;
                        }
                    }
                    else if (ch != '\x1B')
                    {
                        pendingBareEsc = false;
                    }
                }

                // Fast printable ASCII run (0x20..0x7E)
                if (ch is >= '\x20' and <= '\x7E')
                {
                    var runStart = i;
                    i++;
                    while (i < len && span[i] is >= '\x20' and <= '\x7E')
                    {
                        i++;
                    }
                    sb.Append(span.Slice(runStart, i - runStart));
                    if (buildMap)
                    {
                        for (var k = runStart; k < i; k++)
                        {
                            mapStarts!.Add(k);
                            mapEnds!.Add(k + 1);
                        }
                    }
                    continue;
                }

                // 7-bit ESC sequences (skipping VT500/ECMA-48 ignorable inner C0/DEL controls)
                if (ch == '\x1B')
                {
                    var p = i + 1;
                    while (p < len && IsIgnorableEscInnerControl(span[p])) p++;
                    if (p >= len)
                    {
                        pendingBareEsc = true;
                        i = len;
                        continue;
                    }

                    var next = span[p];
                    if (next == '\x1B')
                    {
                        pendingBareEsc = true;
                        i = p;
                        continue;
                    }
                    if (next is '\x18' or '\x1A' or '\r' or '\n')
                    {
                        pendingBareEsc = false;
                        i = p;
                        continue;
                    }

                    if (next == '[')
                    {
                        var paramStart = p + 1;
                        var j = paramStart;
                        while (j < len && (span[j] is (>= '\x30' and <= '\x3F') || IsIgnorableEscInnerControl(span[j]))) j++;
                        var paramEnd = j;
                        while (j < len && (span[j] is (>= '\x20' and <= '\x2F') || IsIgnorableEscInnerControl(span[j]))) j++;
                        var interEnd = j;
                        var finalPos = -1;
                        char finalCh = '\0';
                        if (j < len && span[j] is >= '\x40' and <= '\x7E')
                        {
                            finalPos = j;
                            finalCh = span[j];
                            j++;
                        }
                        if (!IsStandardStripCsi(span, paramStart, paramEnd, interEnd, finalPos, finalCh))
                        {
                            pendingBareEsc = false;
                        }
                        i = j;
                    }
                    else if (next == ']')
                    {
                        pendingBareEsc = false;
                        i = ScanStringEscapeEnd(span, p + 1, allowBel: true);
                    }
                    else if (next is 'P' or 'X' or '^' or '_')
                    {
                        pendingBareEsc = false;
                        i = ScanStringEscapeEnd(span, p + 1, allowBel: false);
                    }
                    else if (next is >= '\x20' and <= '\x2F')
                    {
                        pendingBareEsc = false;
                        var j = p + 1;
                        while (j < len && (span[j] is (>= '\x20' and <= '\x2F') || IsIgnorableEscInnerControl(span[j]))) j++;
                        if (j < len && span[j] is >= '\x30' and <= '\x7E') j++;
                        i = j;
                    }
                    else if (next is >= '\x30' and <= '\x7E')
                    {
                        pendingBareEsc = false;
                        i = p + 1;
                    }
                    else
                    {
                        pendingBareEsc = false;
                        i = p;
                    }

                    continue;
                }

                // C1 control characters U+0080..U+009F
                if (ch is >= '\x80' and <= '\x9F')
                {
                    if (ch == '\x9B')
                    {
                        var paramStart = i + 1;
                        var j = paramStart;
                        while (j < len && (span[j] is (>= '\x30' and <= '\x3F') || IsIgnorableEscInnerControl(span[j]))) j++;
                        var paramEnd = j;
                        while (j < len && (span[j] is (>= '\x20' and <= '\x2F') || IsIgnorableEscInnerControl(span[j]))) j++;
                        var interEnd = j;
                        var finalPos = -1;
                        char finalCh = '\0';
                        if (j < len && span[j] is >= '\x40' and <= '\x7E')
                        {
                            finalPos = j;
                            finalCh = span[j];
                            j++;
                        }
                        if (!IsStandardStripCsi(span, paramStart, paramEnd, interEnd, finalPos, finalCh))
                        {
                            pendingBareEsc = false;
                        }
                        i = j;
                    }
                    else if (ch == '\x9D')
                    {
                        pendingBareEsc = false;
                        i = ScanStringEscapeEnd(span, i + 1, allowBel: true);
                    }
                    else if (ch is '\x90' or '\x98' or '\x9E' or '\x9F')
                    {
                        pendingBareEsc = false;
                        i = ScanStringEscapeEnd(span, i + 1, allowBel: false);
                    }
                    else
                    {
                        pendingBareEsc = false;
                        sb.Append(' ');
                        if (buildMap)
                        {
                            mapStarts!.Add(i);
                            mapEnds!.Add(i + 1);
                        }
                        i++;
                    }

                    continue;
                }

                // C0 controls (except ESC), DEL, U+2028, U+2029 -> space
                if (ch < '\x20' || ch == '\x7F' || ch == '\u2028' || ch == '\u2029')
                {
                    pendingBareEsc = false;
                    sb.Append(' ');
                    if (buildMap)
                    {
                        mapStarts!.Add(i);
                        mapEnds!.Add(i + 1);
                    }
                    i++;
                    continue;
                }

                // Normal non-ASCII Unicode scalar / surrogate pair preserved verbatim
                pendingBareEsc = false;
                sb.Append(ch);
                if (buildMap)
                {
                    mapStarts!.Add(i);
                    mapEnds!.Add(i + 1);
                }
                i++;
            }

            return (sb.ToString(), mapStarts?.ToArray(), mapEnds?.ToArray());
        }

        private static void CollectExplicitSecretsAcrossEscProjection(
            string raw,
            List<string> expandedSecrets,
            List<SpanRange> rawSpans)
        {
            var span = raw.AsSpan();
            var len = span.Length;
            var sb = new StringBuilder(len);
            var starts = new List<int>(len);
            var ends = new List<int>(len);

            var i = 0;
            while (i < len)
            {
                var ch = span[i];
                if (ch == '\x1B' && i + 1 < len)
                {
                    var pEsc = i + 1;
                    while (pEsc < len && IsIgnorableEscInnerControl(span[pEsc])) pEsc++;
                    if (pEsc >= len)
                    {
                        i = len;
                        continue;
                    }
                    var next = span[pEsc];
                    if (next == '[')
                    {
                        var seqStart = i;
                        var paramStart = pEsc + 1;
                        var j = paramStart;
                        while (j < len && (span[j] is (>= '\x30' and <= '\x3F') || IsIgnorableEscInnerControl(span[j]))) j++;
                        var paramEnd = j;
                        while (j < len && (span[j] is (>= '\x20' and <= '\x2F') || IsIgnorableEscInnerControl(span[j]))) j++;
                        var interEnd = j;
                        var finalPos = -1;
                        char finalCh = '\0';
                        if (j < len && span[j] is >= '\x40' and <= '\x7E')
                        {
                            finalPos = j;
                            finalCh = span[j];
                            j++;
                        }

                        if (!IsStandardStripCsi(span, paramStart, paramEnd, interEnd, finalPos, finalCh))
                        {
                            var first = true;
                            for (var k = paramStart; k < j; k++)
                            {
                                if (IsIgnorableEscInnerControl(span[k])) continue;
                                sb.Append(span[k]);
                                starts.Add(first ? seqStart : k);
                                ends.Add(k + 1);
                                first = false;
                            }
                        }

                        i = j;
                        continue;
                    }
                    if (next is >= '\x20' and <= '\x2F')
                    {
                        var seqStart = i;
                        var j = pEsc + 1;
                        while (j < len && (span[j] is (>= '\x20' and <= '\x2F') || IsIgnorableEscInnerControl(span[j]))) j++;
                        if (j < len && span[j] is >= '\x30' and <= '\x7E') j++;
                        var first = true;
                        for (var k = pEsc; k < j; k++)
                        {
                            if (IsIgnorableEscInnerControl(span[k])) continue;
                            sb.Append(span[k]);
                            starts.Add(first ? seqStart : k);
                            ends.Add(k + 1);
                            first = false;
                        }
                        i = j;
                        continue;
                    }
                    if (next is >= '\x30' and <= '\x7E' && next is not (']' or 'P' or 'X' or '^' or '_'))
                    {
                        sb.Append(next);
                        starts.Add(i);
                        ends.Add(pEsc + 1);
                        i = pEsc + 1;
                        continue;
                    }
                }

                sb.Append(ch);
                starts.Add(i);
                ends.Add(i + 1);
                i++;
            }

            var proj = sb.ToString();
            var startsArr = starts.ToArray();
            var endsArr = ends.ToArray();
            for (var k = 0; k < expandedSecrets.Count; k++)
            {
                CollectSubstringSpans(proj, expandedSecrets[k], startsArr, endsArr, 0, rawSpans);
            }
        }

        // -------------------------------------------------------------------------
        // Clean-text O(N) Scanners (Explicit, Auth Schemes, v1 Hex, Credential Prefixes, URL Userinfo)
        // -------------------------------------------------------------------------

        private static void PushMappedSpan(
            int startIdx,
            int endIdxInclusive,
            int[]? mapStarts,
            int[]? mapEnds,
            int baseOffset,
            List<SpanRange> outSpans)
        {
            if (endIdxInclusive < startIdx)
            {
                return;
            }

            var s = mapStarts is not null ? mapStarts[startIdx] : baseOffset + startIdx;
            var e = mapEnds is not null ? mapEnds[endIdxInclusive] : baseOffset + endIdxInclusive + 1;
            if (e > s && s >= 0)
            {
                outSpans.Add(new SpanRange(s, e));
            }
        }

        private static void CollectCleanSpans(
            string text,
            int[]? mapStarts,
            int[]? mapEnds,
            int baseOffset,
            List<string> expandedSecrets,
            List<SpanRange> outSpans)
        {
            for (var k = 0; k < expandedSecrets.Count; k++)
            {
                CollectSubstringSpans(text, expandedSecrets[k], mapStarts, mapEnds, baseOffset, outSpans);
            }

            CollectAuthSpans(text, mapStarts, mapEnds, baseOffset, outSpans);
            CollectWebhookHeaderSpans(text, mapStarts, mapEnds, baseOffset, outSpans);
            CollectV1HexSpans(text, mapStarts, mapEnds, baseOffset, outSpans);
            CollectCredentialPrefixSpans(text, mapStarts, mapEnds, baseOffset, outSpans);
            CollectUrlUserinfoSpans(text, mapStarts, mapEnds, baseOffset, outSpans);
        }

        private static void CollectSubstringSpans(
            string haystack,
            string needle,
            int[]? mapStarts,
            int[]? mapEnds,
            int baseOffset,
            List<SpanRange> outSpans)
        {
            var nLen = needle.Length;
            var hLen = haystack.Length;
            if (nLen == 0 || nLen > hLen)
            {
                return;
            }

            var pos = 0;
            while (pos <= hLen - nLen)
            {
                var idx = haystack.IndexOf(needle, pos, StringComparison.Ordinal);
                if (idx < 0)
                {
                    break;
                }

                PushMappedSpan(idx, idx + nLen - 1, mapStarts, mapEnds, baseOffset, outSpans);
                pos = idx + nLen;
            }
        }

        private static bool IsSecretStartBoundary(ReadOnlySpan<char> text, int idx)
        {
            if (idx <= 0)
            {
                return true;
            }

            var prev = text[idx - 1];
            if (!IsWordChar(prev))
            {
                return true;
            }

            if (idx >= 2 && text[idx - 2] == '\\' && prev is 'n' or 'r' or 't' or 'b' or 'f' or 'v' or '0')
            {
                return true;
            }

            if (idx >= 3 && text[idx - 3] == '%' && IsHexChar(text[idx - 2]) && IsHexChar(text[idx - 1]))
            {
                var cp = (HexValue(text[idx - 2]) << 4) | HexValue(text[idx - 1]);
                if (cp <= 0x1F || cp == 0x7F)
                {
                    return true;
                }
            }

            if (idx >= 4 && text[idx - 4] == '\\' && text[idx - 3] is 'x' or 'X'
                && IsHexChar(text[idx - 2]) && IsHexChar(text[idx - 1]))
            {
                var cp = (HexValue(text[idx - 2]) << 4) | HexValue(text[idx - 1]);
                if (cp <= 0x1F || cp == 0x7F)
                {
                    return true;
                }
            }

            return false;
        }

        private static bool TryMatchAuthSchemeAt(ReadOnlySpan<char> text, int offset, out int schemeKind, out int schemeLen)
        {
            // 1 = hmac-sha256, 2 = bearer, 3 = basic, 4 = token
            var slice = text.Slice(offset);
            if (StartsWithAsciiIgnoreCase(slice, "hmac-sha256"))
            {
                schemeKind = 1;
                schemeLen = 11;
                return true;
            }
            if (StartsWithAsciiIgnoreCase(slice, "bearer"))
            {
                schemeKind = 2;
                schemeLen = 6;
                return true;
            }
            if (StartsWithAsciiIgnoreCase(slice, "basic"))
            {
                schemeKind = 3;
                schemeLen = 5;
                return true;
            }
            if (StartsWithAsciiIgnoreCase(slice, "token"))
            {
                schemeKind = 4;
                schemeLen = 5;
                return true;
            }

            schemeKind = 0;
            schemeLen = 0;
            return false;
        }

        private static bool PrecededByAuthScheme(ReadOnlySpan<char> text, int offset)
        {
            if (offset >= 11 && StartsWithAsciiIgnoreCase(text.Slice(offset - 11, 11), "hmac-sha256")) return true;
            if (offset >= 6 && StartsWithAsciiIgnoreCase(text.Slice(offset - 6, 6), "bearer")) return true;
            if (offset >= 5 && StartsWithAsciiIgnoreCase(text.Slice(offset - 5, 5), "basic")) return true;
            if (offset >= 5 && StartsWithAsciiIgnoreCase(text.Slice(offset - 5, 5), "token")) return true;
            return false;
        }

        private static (bool IsChallengeHeader, bool IsAuthorizationHeader) ClassifyPrecedingHttpHeader(
            ReadOnlySpan<char> text,
            int offset)
        {
            var p = offset - 1;
            while (p >= 0 && text[p] is ' ' or '\t') p--;
            if (p >= 0 && text[p] is '"' or '\'')
            {
                p--;
                if (p >= 0 && text[p] == '\\') p--;
                while (p >= 0 && text[p] is ' ' or '\t') p--;
            }

            if (p < 0 || text[p] != ':')
            {
                return (false, false);
            }

            p--;
            while (p >= 0 && text[p] is ' ' or '\t') p--;
            if (p >= 0 && text[p] is '"' or '\'')
            {
                p--;
                if (p >= 0 && text[p] == '\\') p--;
            }

            var wordEnd = p + 1;
            while (p >= 0 && (IsWordChar(text[p]) || text[p] == '-'))
            {
                p--;
            }

            var headerName = text.Slice(p + 1, wordEnd - (p + 1));
            if (headerName.Length == 16 && StartsWithAsciiIgnoreCase(headerName, "www-authenticate"))
            {
                return (true, false);
            }
            if (headerName.Length == 18 && StartsWithAsciiIgnoreCase(headerName, "proxy-authenticate"))
            {
                return (true, false);
            }
            if (headerName.Length == 13 && StartsWithAsciiIgnoreCase(headerName, "authorization"))
            {
                return (false, true);
            }
            if (headerName.Length == 19 && StartsWithAsciiIgnoreCase(headerName, "proxy-authorization"))
            {
                return (false, true);
            }

            return (false, false);
        }

        private static int QuotedEscapeLen(ReadOnlySpan<char> text, int pos)
        {
            var len = text.Length;
            if (pos + 1 >= len || text[pos] != '\\')
            {
                return 0;
            }

            var next = text[pos + 1];
            if (next is '\\' or '"' or '\'' or '/')
            {
                return 2;
            }

            if (next is 'x' or 'X' && pos + 3 < len && IsHexChar(text[pos + 2]) && IsHexChar(text[pos + 3]))
            {
                return 4;
            }

            if (next is 'u' or 'U' && pos + 3 < len && text[pos + 2] == '{')
            {
                var limit = Math.Min(len - 1, pos + 16);
                for (var k = pos + 3; k <= limit; k++)
                {
                    if (text[k] == '}')
                    {
                        var hexLen = k - (pos + 3);
                        if (hexLen >= 1)
                        {
                            var allHex = true;
                            for (var h = pos + 3; h < k; h++)
                            {
                                if (!IsHexChar(text[h]))
                                {
                                    allHex = false;
                                    break;
                                }
                            }
                            if (allHex)
                            {
                                return k - pos + 1;
                            }
                        }
                        return 0;
                    }
                }
                return 0;
            }

            if (next is 'u' or 'U' && pos + 5 < len
                && IsHexChar(text[pos + 2]) && IsHexChar(text[pos + 3])
                && IsHexChar(text[pos + 4]) && IsHexChar(text[pos + 5]))
            {
                return 6;
            }

            return 0;
        }

        private static bool IsKnownAuthProseWord(ReadOnlySpan<char> token)
        {
            if (token.Length == 0 || token.Length > 20)
            {
                return false;
            }

            for (var i = 0; i < token.Length; i++)
            {
                var ch = token[i];
                if (ch is not ((>= 'A' and <= 'Z') or (>= 'a' and <= 'z')))
                {
                    return false;
                }
            }

            return AuthProseWords.Contains(token.ToString());
        }

        private static bool IsChallengeParamNameEq(ReadOnlySpan<char> nameWithEq)
        {
            if (nameWithEq.Length < 2 || nameWithEq[nameWithEq.Length - 1] != '=')
            {
                return false;
            }

            var name = nameWithEq.Slice(0, nameWithEq.Length - 1);
            return name.Length <= 20 && ChallengeParamNames.Contains(name.ToString());
        }

        private static bool IsRedactedSentinel(ReadOnlySpan<char> span) =>
            span.SequenceEqual(Redacted.AsSpan());

        private static void CollectAuthSpans(
            string text,
            int[]? mapStarts,
            int[]? mapEnds,
            int baseOffset,
            List<SpanRange> outSpans)
        {
            var span = text.AsSpan();
            var len = span.Length;
            var lastNonSepInToken = -1;
            var cachedWsStart = -1;
            var cachedWsEnd = -1;

            var i = 0;
            while (i < len)
            {
                var ch = span[i];
                if (ch is not ('H' or 'h' or 'B' or 'b' or 'T' or 't'))
                {
                    i++;
                    continue;
                }

                if (!TryMatchAuthSchemeAt(span, i, out var schemeKind, out var schemeLen))
                {
                    i++;
                    continue;
                }

                var offset = i;
                var schemeEnd = offset + schemeLen;
                i = schemeEnd;

                // O(1) monotonic high-water skip for repeated Bearer: x 50K
                if (schemeEnd <= lastNonSepInToken)
                {
                    continue;
                }

                if (!IsSecretStartBoundary(span, offset) && !PrecededByAuthScheme(span, offset))
                {
                    continue;
                }

                var (inChallengeHeader, inAuthorizationHeader) = ClassifyPrecedingHttpHeader(span, offset);
                var isChallengeEligibleScheme = schemeKind is 2 or 3; // Bearer or Basic only

                char schemeOpenQuote = '\0';
                var pos = schemeEnd;
                if (offset > 0 && span[offset - 1] is '"' or '\'')
                {
                    var oq = span[offset - 1];
                    var bsCount = CountPrecedingBackslashes(span, offset - 1);
                    var schemeEscQuote = (bsCount % 2) == 1;
                    if (!schemeEscQuote)
                    {
                        schemeOpenQuote = oq;
                    }

                    // Consume matching closing quote immediately after scheme name and clear schemeOpenQuote
                    if (schemeEscQuote)
                    {
                        if (pos + bsCount < len && span[pos + bsCount] == oq)
                        {
                            var allBs = true;
                            for (var b = 0; b < bsCount; b++)
                            {
                                if (span[pos + b] != '\\')
                                {
                                    allBs = false;
                                    break;
                                }
                            }
                            if (allBs)
                            {
                                pos += bsCount + 1;
                                schemeOpenQuote = '\0';
                            }
                        }
                        else if (pos + 1 < len && span[pos] == '\\' && span[pos + 1] == oq)
                        {
                            pos += 2;
                            schemeOpenQuote = '\0';
                        }
                    }
                    else if (pos < len && span[pos] == oq)
                    {
                        pos++;
                        schemeOpenQuote = '\0';
                    }
                }

                // Forward-only O(N) loop past separators, empty/whitespace-only quotes, and comma-separated auth-params
                var inCommaParamContinuation = false;
                while (true)
                {
                    var sepStart = pos;
                    var hasNonWsSep = false;
                    var hasColonOrPlusSep = false;
                    var eqSepCount = 0;
                    if (inCommaParamContinuation)
                    {
                        while (pos < len && span[pos] is ' ' or '\t')
                        {
                            pos++;
                        }
                        if (pos >= len)
                        {
                            break;
                        }
                    }
                    else
                    {
                        while (pos < len)
                        {
                            var sc = span[pos];
                            if (sc is ' ' or '\t')
                            {
                                pos++;
                            }
                            else if (sc is ':' or '+')
                            {
                                hasNonWsSep = true;
                                hasColonOrPlusSep = true;
                                pos++;
                            }
                            else if (sc == '=')
                            {
                                hasNonWsSep = true;
                                eqSepCount++;
                                pos++;
                            }
                            else
                            {
                                break;
                            }
                        }

                        if (pos == sepStart || pos >= len)
                        {
                            break;
                        }
                    }

                    var sepEnd = pos;

                    // If another auth-scheme keyword immediately follows as unquoted word, stop so outer loop processes it cleanly
                    if (!inCommaParamContinuation && TryMatchAuthSchemeAt(span, pos, out _, out var adjLen))
                    {
                        var afterAdj = pos + adjLen;
                        if (afterAdj < len && span[afterAdj] is ' ' or '\t' or ':' or '=' or '+')
                        {
                            i = pos;
                            break;
                        }
                    }

                    char quoteChar = '\0';
                    var escapedQuote = false;
                    if (!inCommaParamContinuation)
                    {
                        if (span[pos] == '\\' && pos + 1 < len && span[pos + 1] is '"' or '\'')
                        {
                            quoteChar = span[pos + 1];
                            escapedQuote = true;
                            pos += 2;
                        }
                        else if (span[pos] is '"' or '\'')
                        {
                            quoteChar = span[pos];
                            pos++;
                        }

                        if (quoteChar != '\0')
                        {
                            while (pos < len && span[pos] is ' ' or '\t') pos++;
                        }
                    }

                    var tokStart = pos;
                    if (tokStart + Redacted.Length <= len && span.Slice(tokStart, Redacted.Length).SequenceEqual(Redacted.AsSpan()))
                    {
                        var afterRed = tokStart + Redacted.Length;
                        bool afterIsDelim;
                        if (quoteChar != '\0')
                        {
                            afterIsDelim = afterRed >= len
                                || span[afterRed] < '\x20'
                                || span[afterRed] >= '\x7F'
                                || (!escapedQuote && span[afterRed] == quoteChar)
                                || (escapedQuote && afterRed + 1 < len && span[afterRed] == '\\' && span[afterRed + 1] == quoteChar);
                        }
                        else
                        {
                            afterIsDelim = afterRed >= len
                                || span[afterRed] <= '\x20'
                                || span[afterRed] >= '\x7F'
                                || span[afterRed] is ',' or '}' or ']' or ';' or '"' or '\'' or '\\';
                        }

                        if (afterIsDelim)
                        {
                            if (afterRed - 1 > lastNonSepInToken) lastNonSepInToken = afterRed - 1;
                            // Still allow comma-separated params after [REDACTED] (e.g. "Bearer [REDACTED], b==SECRET2")
                            var nextAfterRed = afterRed;
                            while (nextAfterRed < len && span[nextAfterRed] is ' ' or '\t') nextAfterRed++;
                            if (nextAfterRed < len && span[nextAfterRed] == ',')
                            {
                                pos = nextAfterRed + 1;
                                inCommaParamContinuation = true;
                                continue;
                            }
                            break;
                        }

                        // Attacker glued a real token directly onto [REDACTED] (e.g. Bearer [REDACTED]SECRET99)
                        pos = afterRed;
                    }

                    var tokLastNonSep = -1;
                    while (pos < len)
                    {
                        var c = span[pos];
                        if (quoteChar != '\0')
                        {
                            if ((c < '\x20' && c != '\t') || c >= '\x7F' || c is '\r' or '\n') break;
                            if (escapedQuote && c == '\\' && pos + 1 < len && span[pos + 1] == quoteChar) break;
                            if (!escapedQuote && c == quoteChar) break;
                            if (c == '\\')
                            {
                                var escAdv = QuotedEscapeLen(span, pos);
                                if (escAdv > 0)
                                {
                                    tokLastNonSep = pos + escAdv - 1;
                                    pos += escAdv;
                                    continue;
                                }
                                break;
                            }
                            if (c is not (' ' or '\t' or '=' or '+' or ':')) tokLastNonSep = pos;
                            pos++;
                            continue;
                        }

                        if (c <= '\x20' || c >= '\x7F' || c is ',' or '}' or ']' or ';' or '"' or '\'' or '\\')
                        {
                            break;
                        }
                        if (c is not ('=' or '+' or ':')) tokLastNonSep = pos;
                        pos++;
                    }

                    var tokLen = pos - tokStart;
                    if (tokLen == 0)
                    {
                        // Consume empty or whitespace-only quote pair and continue scanning forward (Bearer "" "" REALTOKEN99)
                        if (quoteChar != '\0')
                        {
                            if (escapedQuote && pos + 1 < len && span[pos] == '\\' && span[pos + 1] == quoteChar)
                            {
                                pos += 2;
                                continue;
                            }
                            if (!escapedQuote && pos < len && span[pos] == quoteChar)
                            {
                                pos++;
                                continue;
                            }
                        }
                        break;
                    }

                    var tokSpan = span.Slice(tokStart, tokLen);
                    if (IsRedactedSentinel(tokSpan))
                    {
                        break;
                    }

                    // If quoted value is a repeated auth-scheme keyword (e.g. Bearer "Bearer" REALTOKEN99), skip quote and keep scanning!
                    if (quoteChar != '\0' && TryMatchAuthSchemeAt(tokSpan, 0, out _, out var qSchemeLen) && qSchemeLen == tokSpan.Length)
                    {
                        if (escapedQuote && pos + 1 < len && span[pos] == '\\' && span[pos + 1] == quoteChar)
                        {
                            pos += 2;
                            continue;
                        }
                        if (!escapedQuote && pos < len && span[pos] == quoteChar)
                        {
                            pos++;
                            continue;
                        }
                    }

                    // Check for RFC 9110 auth-param `name [BWS]=+[BWS] value` following an unquoted token.
                    var wasAuthParam = false;
                    var skippedAllowedChallenge = false;
                    if (quoteChar == '\0')
                    {
                        var eqCount = 0;
                        for (var k = 0; k < tokSpan.Length; k++)
                        {
                            if (tokSpan[k] == '=') eqCount++;
                        }

                        var trailEqStart = tokSpan.Length;
                        while (trailEqStart > 0 && tokSpan[trailEqStart - 1] == '=')
                        {
                            trailEqStart--;
                        }
                        var trailEqCount = tokSpan.Length - trailEqStart;

                        ReadOnlySpan<char> paramNameNoEq = default;
                        var hasParamEq = false;
                        var paramEqCount = 0;
                        var afterEqPos = -1;
                        var hadBwsBeforeEq = false;

                        if (trailEqCount >= 1 && trailEqStart >= 1)
                        {
                            paramNameNoEq = tokSpan.Slice(0, trailEqStart);
                            hasParamEq = true;
                            paramEqCount = trailEqCount;
                            afterEqPos = pos;
                        }
                        else
                        {
                            // O(N) cached whitespace peek so ("Authorization:Basic:a." * 800 + "a" + " " * 8000 + "=") is linear!
                            int peek;
                            if (cachedWsStart <= pos && pos <= cachedWsEnd)
                            {
                                peek = cachedWsEnd;
                            }
                            else
                            {
                                peek = pos;
                                while (peek < len && span[peek] is ' ' or '\t') peek++;
                                if (peek > pos)
                                {
                                    cachedWsStart = pos;
                                    cachedWsEnd = peek;
                                }
                            }

                            if (peek < len && span[peek] == '=')
                            {
                                var eqEnd = peek;
                                while (eqEnd < len && span[eqEnd] == '=') eqEnd++;
                                paramNameNoEq = tokSpan;
                                hasParamEq = true;
                                paramEqCount = eqEnd - peek;
                                afterEqPos = eqEnd;
                                hadBwsBeforeEq = true;
                            }
                        }

                        if (hasParamEq && afterEqPos >= 0)
                        {
                            var valPos = afterEqPos;
                            if (cachedWsStart <= valPos && valPos <= cachedWsEnd)
                            {
                                valPos = cachedWsEnd;
                            }
                            else
                            {
                                var ws0 = valPos;
                                while (valPos < len && span[valPos] is ' ' or '\t') valPos++;
                                if (valPos > ws0)
                                {
                                    cachedWsStart = ws0;
                                    cachedWsEnd = valPos;
                                }
                            }

                            char valQuoteChar = '\0';
                            var valEscQuote = false;
                            if (valPos < len)
                            {
                                if (span[valPos] is '"' or '\'')
                                {
                                    valQuoteChar = span[valPos];
                                }
                                else if (span[valPos] == '\\' && valPos + 1 < len && span[valPos + 1] is '"' or '\'')
                                {
                                    valQuoteChar = span[valPos + 1];
                                    valEscQuote = true;
                                }
                            }

                            var isOuterCloseQuote = valQuoteChar != '\0'
                                && !valEscQuote
                                && schemeOpenQuote != '\0'
                                && valQuoteChar == schemeOpenQuote;

                            var isAllowedChallengeParamName =
                                paramEqCount == 1
                                && eqCount <= 1
                                && paramNameNoEq.Length <= 20
                                && ChallengeParamNames.Contains(paramNameNoEq.ToString());

                            if (valQuoteChar != '\0' && !isOuterCloseQuote)
                            {
                                wasAuthParam = true;
                                var isAllowedChallenge = inChallengeHeader
                                    && isChallengeEligibleScheme
                                    && !hasNonWsSep
                                    && valQuoteChar == '"'
                                    && isAllowedChallengeParamName;

                                pos = valPos + (valEscQuote ? 2 : 1);
                                while (pos < len)
                                {
                                    var vc = span[pos];
                                    if ((vc < '\x20' && vc != '\t') || vc >= '\x7F' || vc is '\r' or '\n') break;
                                    if (valEscQuote && vc == '\\' && pos + 1 < len && span[pos + 1] == valQuoteChar)
                                    {
                                        pos += 2;
                                        break;
                                    }
                                    if (!valEscQuote && vc == valQuoteChar)
                                    {
                                        pos++;
                                        break;
                                    }
                                    if (vc == '\\')
                                    {
                                        var escAdv = QuotedEscapeLen(span, pos);
                                        if (escAdv > 0)
                                        {
                                            tokLastNonSep = pos + escAdv - 1;
                                            pos += escAdv;
                                            continue;
                                        }
                                        break;
                                    }
                                    if (vc is not (' ' or '\t' or '=' or '+' or ':')) tokLastNonSep = pos;
                                    pos++;
                                }

                                if (isAllowedChallenge)
                                {
                                    skippedAllowedChallenge = true;
                                }
                            }
                            else if (valQuoteChar == '\0'
                                && valPos < len
                                && (hadBwsBeforeEq || valPos > afterEqPos))
                            {
                                var vc0 = span[valPos];
                                if (vc0 > '\x20' && vc0 < '\x7F' && vc0 is not (',' or '}' or ']' or ';' or '"' or '\'' or '\\'))
                                {
                                    var valStart = valPos;
                                    var valScan = valPos;
                                    var valLastNonSep = tokLastNonSep;
                                    while (valScan < len)
                                    {
                                        var vc = span[valScan];
                                        if (vc <= '\x20' || vc >= '\x7F' || vc is ',' or '}' or ']' or ';' or '"' or '\'' or '\\')
                                        {
                                            break;
                                        }
                                        if (vc is not ('=' or '+' or ':')) valLastNonSep = valScan;
                                        valScan++;
                                    }

                                    var unquotedValSpan = span.Slice(valStart, valScan - valStart);

                                    // For Base64-like trailing `==` without BWS before `=`, preserve trailing prose words
                                    // (e.g. `Basic dXNlcjpwYXNz== done`), while redacting non-prose values (`Authorization: Basic realm== SECRET99`).
                                    if (!hadBwsBeforeEq && paramEqCount >= 2 && IsKnownAuthProseWord(unquotedValSpan))
                                    {
                                        // Leave pos at end of `tokSpan` so only the Base64 token is redacted and trailing prose stays untouched.
                                    }
                                    else
                                    {
                                        wasAuthParam = true;
                                        pos = valScan;
                                        tokLastNonSep = valLastNonSep;

                                        // Preserve legitimate WWW-Authenticate / Proxy-Authenticate unquoted challenge (e.g. realm = Paymos)
                                        if (inChallengeHeader && isChallengeEligibleScheme && !hasNonWsSep && isAllowedChallengeParamName)
                                        {
                                            skippedAllowedChallenge = true;
                                        }
                                        else if (!inAuthorizationHeader
                                            && !hasNonWsSep
                                            && paramEqCount == 1
                                            && eqCount == 0
                                            && IsKnownAuthProseWord(paramNameNoEq)
                                            && IsKnownAuthProseWord(unquotedValSpan))
                                        {
                                            // Preserve benign prose like "Basic setup = done"
                                            break;
                                        }
                                    }
                                }
                            }
                            else if (inChallengeHeader && isChallengeEligibleScheme && !hasNonWsSep && isAllowedChallengeParamName)
                            {
                                wasAuthParam = true;
                                skippedAllowedChallenge = true;
                            }
                        }
                        else if (eqCount >= 1)
                        {
                            // Tight name=value or name==value (e.g. WWW-Authenticate: Basic realm=Paymos vs Authorization: Basic realm==SECRETTOKEN99)
                            var eqIdx = tokSpan.IndexOf('=');
                            if (eqIdx > 0 && eqIdx < tokSpan.Length - 1)
                            {
                                wasAuthParam = true;
                                if (eqCount == 1)
                                {
                                    var tightName = tokSpan.Slice(0, eqIdx);
                                    if (inChallengeHeader
                                        && isChallengeEligibleScheme
                                        && !hasNonWsSep
                                        && tightName.Length <= 20
                                        && ChallengeParamNames.Contains(tightName.ToString()))
                                    {
                                        skippedAllowedChallenge = true;
                                    }
                                }
                            }
                        }
                        else if (inCommaParamContinuation)
                        {
                            // Trailing non-param token after comma (e.g. `Basic realm="ok", done`) — do not over-redact prose
                            break;
                        }
                        else if (!inAuthorizationHeader
                            && (!hasNonWsSep
                                || (schemeKind == 4
                                    && !hasColonOrPlusSep
                                    && eqSepCount == 1
                                    && sepEnd > sepStart + 2
                                    && span[sepStart] is ' ' or '\t'
                                    && span[sepEnd - 1] is ' ' or '\t'))
                            && IsKnownAuthProseWord(tokSpan))
                        {
                            // Preserve benign prose words (e.g. "Bearer token", "Basic authentication", "Bearer token = ok")
                            break;
                        }
                    }

                    if (!skippedAllowedChallenge)
                    {
                        // Trim trailing sentence punctuation on unquoted non-param prose tokens
                        var emitEnd = pos;
                        if (quoteChar == '\0')
                        {
                            while (emitEnd > tokStart
                                && span[emitEnd - 1] == '.'
                                && (emitEnd == len || char.IsWhiteSpace(span[emitEnd])))
                            {
                                emitEnd--;
                            }
                        }

                        if (emitEnd > tokStart)
                        {
                            if (tokLastNonSep > lastNonSepInToken)
                            {
                                lastNonSepInToken = tokLastNonSep;
                            }

                            PushMappedSpan(tokStart, emitEnd - 1, mapStarts, mapEnds, baseOffset, outSpans);
                        }
                    }

                    // Continue forward-only across comma-separated auth-params on the same line,
                    // including consecutive RFC 9110 empty comma elements (`, ,`).
                    if (wasAuthParam)
                    {
                        var commaPos = pos;
                        var sawComma = false;
                        while (commaPos < len)
                        {
                            var cc = span[commaPos];
                            if (cc is ' ' or '\t')
                            {
                                commaPos++;
                            }
                            else if (cc == ',')
                            {
                                sawComma = true;
                                commaPos++;
                            }
                            else
                            {
                                break;
                            }
                        }

                        if (sawComma && commaPos < len)
                        {
                            pos = commaPos;
                            if (pos > i) i = pos;
                            inCommaParamContinuation = true;
                            continue;
                        }
                    }

                    break;
                }
            }
        }

        private static void CollectWebhookHeaderSpans(
            string text,
            int[]? mapStarts,
            int[]? mapEnds,
            int baseOffset,
            List<SpanRange> outSpans)
        {
            const string targetLower = "x-webhook-signature";
            var span = text.AsSpan();
            var len = span.Length;
            var i = 0;

            while (i <= len - targetLower.Length)
            {
                if (span[i] is not ('X' or 'x'))
                {
                    i++;
                    continue;
                }

                if (i > 0 && (IsWordChar(span[i - 1]) || span[i - 1] == '-'))
                {
                    i++;
                    continue;
                }

                if (!StartsWithAsciiIgnoreCase(span.Slice(i), targetLower))
                {
                    i++;
                    continue;
                }

                var p = i + targetLower.Length;
                if (p < len && span[p] == '\\' && p + 1 < len && span[p + 1] is '"' or '\'') p += 2;
                else if (p < len && span[p] is '"' or '\'') p++;

                while (p < len && span[p] is ' ' or '\t') p++;
                if (p >= len || span[p] is not (':' or '='))
                {
                    i = p;
                    continue;
                }

                while (p < len && span[p] is ':' or '=') p++;
                while (p < len && span[p] is ' ' or '\t') p++;
                if (p < len && span[p] == '\\' && p + 1 < len && span[p + 1] is '"' or '\'') p += 2;
                else if (p < len && span[p] is '"' or '\'') p++;

                var valStart = p;
                var maxEnd = Math.Min(len, valStart + 512);
                while (p < maxEnd && span[p] is not ('\r' or '\n' or '"' or '\'' or '\\'))
                {
                    p++;
                }

                if (p > valStart)
                {
                    var valSpan = span.Slice(valStart, p - valStart);
                    if (!IsRedactedSentinel(valSpan))
                    {
                        PushMappedSpan(valStart, p - 1, mapStarts, mapEnds, baseOffset, outSpans);
                    }
                }

                i = Math.Max(p, i + targetLower.Length);
            }
        }

        private static void CollectV1HexSpans(
            string text,
            int[]? mapStarts,
            int[]? mapEnds,
            int baseOffset,
            List<SpanRange> outSpans)
        {
            var span = text.AsSpan();
            var len = span.Length;
            if (len < 19)
            {
                return;
            }

            var i = 0;
            while (i <= len - 3)
            {
                if (span[i] is not ('v' or 'V') || span[i + 1] is not (>= '1' and <= '9'))
                {
                    i++;
                    continue;
                }

                // Determine if key is quote-wrapped ("v1", 'v1', \"v1\", \'v1\') or strictly unquoted.
                char keyQuote = '\0';
                var keyEscQuote = false;
                if (i > 0 && span[i - 1] is '"' or '\'')
                {
                    keyQuote = span[i - 1];
                    keyEscQuote = i >= 2 && span[i - 2] == '\\';
                }
                else if (i > 0 && IsWordChar(span[i - 1]))
                {
                    i++;
                    continue;
                }

                var p = i + 2;
                while (p < len && span[p] is >= '0' and <= '9') p++;

                if (keyQuote != '\0')
                {
                    if (keyEscQuote)
                    {
                        if (p + 1 >= len || span[p] != '\\' || span[p + 1] != keyQuote)
                        {
                            i = p;
                            continue;
                        }
                        p += 2;
                    }
                    else
                    {
                        if (p >= len || span[p] != keyQuote)
                        {
                            i = p;
                            continue;
                        }
                        p++;
                    }
                }

                // Strictly forbid unmatched closing quote right after unquoted v1 (e.g. `v1":0123456789abcdef`)
                while (p < len && span[p] is ' ' or '\t') p++;
                if (p >= len || span[p] is not ('=' or ':'))
                {
                    i = Math.Max(p, i + 2);
                    continue;
                }

                while (p < len && span[p] is '=' or ':') p++;
                while (p < len && span[p] is ' ' or '\t') p++;

                // Skip any repeated empty/whitespace quote pairs (e.g. `v1="" 0123456789abcdef`, `"v1":"" 0123456789abcdef`)
                while (p < len)
                {
                    if (span[p] == '\\' && p + 1 < len && span[p + 1] is '"' or '\'')
                    {
                        var eq = span[p + 1];
                        var q = p + 2;
                        while (q < len && span[q] is ' ' or '\t') q++;
                        if (q + 1 < len && span[q] == '\\' && span[q + 1] == eq)
                        {
                            p = q + 2;
                            while (p < len && span[p] is ' ' or '\t') p++;
                            continue;
                        }
                        break;
                    }
                    if (span[p] is '"' or '\'')
                    {
                        var eq = span[p];
                        var q = p + 1;
                        while (q < len && span[q] is ' ' or '\t') q++;
                        if (q < len && span[q] == eq)
                        {
                            p = q + 1;
                            while (p < len && span[p] is ' ' or '\t') p++;
                            continue;
                        }
                        break;
                    }
                    break;
                }

                // Optional single opening quote + leading spaces (e.g. `v1= "   0123456789abcdef"`)
                char valQuote = '\0';
                if (p < len && span[p] == '\\' && p + 1 < len && span[p + 1] is '"' or '\'')
                {
                    valQuote = span[p + 1];
                    p += 2;
                    while (p < len && span[p] is ' ' or '\t') p++;
                }
                else if (p < len && span[p] is '"' or '\'')
                {
                    valQuote = span[p];
                    p++;
                    while (p < len && span[p] is ' ' or '\t') p++;
                }

                var hexStart = p;
                while (p < len && IsHexChar(span[p])) p++;
                var hexLen = p - hexStart;

                var rightOk = p == len
                    || (valQuote != '\0' && (span[p] == valQuote || (span[p] == '\\' && p + 1 < len && span[p + 1] == valQuote)))
                    || !IsWordChar(span[p]);

                if (hexLen is >= 16 and <= 128 && rightOk)
                {
                    PushMappedSpan(hexStart, p - 1, mapStarts, mapEnds, baseOffset, outSpans);
                    i = p;
                }
                else
                {
                    i = Math.Max(p, i + 2);
                }
            }
        }

        private static bool IsMaskedPublicKeyTail(ReadOnlySpan<char> tail)
        {
            if (tail.Length == 0)
            {
                return true;
            }

            // Pure asterisks: pk_test_**** or pk_live_*
            var allStars = true;
            for (var i = 0; i < tail.Length; i++)
            {
                if (tail[i] != '*')
                {
                    allStars = false;
                    break;
                }
            }
            if (allStars)
            {
                return true;
            }

            // Canonical pk_test_****abcd masked tail (4 asterisks + 0..4 alnum/_/- chars + optional ).)
            if (tail.Length >= 4 && tail[0] == '*' && tail[1] == '*' && tail[2] == '*' && tail[3] == '*')
            {
                var p = 4;
                var suffixCount = 0;
                while (p < tail.Length && (IsAsciiAlnum(tail[p]) || tail[p] is '_' or '-'))
                {
                    p++;
                    suffixCount++;
                    if (suffixCount > 4)
                    {
                        return false;
                    }
                }
                while (p < tail.Length && tail[p] is ')' or '.')
                {
                    p++;
                }

                return p == tail.Length;
            }

            return false;
        }

        private static bool IsCredentialBodyChar(char ch) =>
            ch > '\x20' && ch < '\x7F' && !CredentialDelimiters.Contains(ch);

        private static bool IsValidPercentAt(ReadOnlySpan<char> s, int i) =>
            i + 2 < s.Length && s[i] == '%' && IsHexChar(s[i + 1]) && IsHexChar(s[i + 2]);

        private static bool IsPercentEncodedDelimiterAt(ReadOnlySpan<char> s, int pos)
        {
            if (!IsValidPercentAt(s, pos))
            {
                return false;
            }

            var byteVal = (HexValue(s[pos + 1]) << 4) | HexValue(s[pos + 2]);
            if (byteVal == '%')
            {
                var p = pos + 3;
                var steps = 0;
                while (steps < MaxDecodePasses && p + 1 < s.Length && s[p] == '2' && s[p + 1] == '5')
                {
                    p += 2;
                    steps++;
                }

                if (p + 1 >= s.Length || !IsHexChar(s[p]) || !IsHexChar(s[p + 1]))
                {
                    return false;
                }

                byteVal = (HexValue(s[p]) << 4) | HexValue(s[p + 1]);
            }

            return byteVal <= 0x20
                || byteVal == 0x7F
                || byteVal == '='
                || (byteVal < 0x7F && CredentialDelimiters.Contains((char)byteVal));
        }

        private static void CollectCredentialPrefixSpans(
            string text,
            int[]? mapStarts,
            int[]? mapEnds,
            int baseOffset,
            List<SpanRange> outSpans)
        {
            var span = text.AsSpan();
            var len = span.Length;
            if (len < 5)
            {
                return;
            }

            var i = 0;
            while (i < len)
            {
                var ch = span[i];
                if (ch is not ('p' or 'P' or 'r' or 'R' or 's' or 'S' or 'w' or 'W'))
                {
                    i++;
                    continue;
                }

                if (i > 0 && IsAsciiAlnum(span[i - 1]))
                {
                    i++;
                    continue;
                }

                string? matchedPrefix = null;
                var matchedIsPk = false;
                for (var p = 0; p < CredentialPrefixes.Count; p++)
                {
                    var pref = CredentialPrefixes[p];
                    if (StartsWithAsciiIgnoreCase(span.Slice(i), pref))
                    {
                        matchedPrefix = pref;
                        matchedIsPk = p is 0 or 1;
                        break;
                    }
                }

                if (matchedPrefix is null)
                {
                    i++;
                    continue;
                }

                var bodyStart = i + matchedPrefix.Length;
                var bodyEnd = bodyStart;
                while (bodyEnd < len)
                {
                    var bc = span[bodyEnd];
                    if (bc == '%')
                    {
                        if (IsPercentEncodedDelimiterAt(span, bodyEnd))
                        {
                            break;
                        }
                        bodyEnd++;
                    }
                    else if (IsCredentialBodyChar(bc))
                    {
                        bodyEnd++;
                    }
                    else if (bc == '\\' && bodyEnd + 1 < len && span[bodyEnd + 1] == '/')
                    {
                        bodyEnd += 2;
                    }
                    else
                    {
                        break;
                    }
                }

                var coreEnd = bodyEnd;
                if (coreEnd > bodyStart
                    && span[coreEnd - 1] == '.'
                    && (coreEnd == len || char.IsWhiteSpace(span[coreEnd])))
                {
                    coreEnd--;
                }

                if (coreEnd <= bodyStart)
                {
                    i = Math.Max(bodyEnd, bodyStart);
                    continue;
                }

                var tailSpan = span.Slice(bodyStart, coreEnd - bodyStart);
                if (matchedIsPk ? IsMaskedPublicKeyTail(tailSpan) : IsAllAsterisks(tailSpan))
                {
                    i = Math.Max(bodyEnd, bodyStart);
                    continue;
                }

                PushMappedSpan(i, coreEnd - 1, mapStarts, mapEnds, baseOffset, outSpans);
                i = bodyEnd;
            }
        }

        private static bool IsAllAsterisks(ReadOnlySpan<char> span)
        {
            for (var i = 0; i < span.Length; i++)
            {
                if (span[i] != '*') return false;
            }
            return true;
        }

        private static void CollectUrlUserinfoSpans(
            string text,
            int[]? mapStarts,
            int[]? mapEnds,
            int baseOffset,
            List<SpanRange> outSpans)
        {
            var span = text.AsSpan();
            var len = span.Length;
            var pos = 0;

            while (pos < len)
            {
                var idx = span.Slice(pos).IndexOf("://", StringComparison.Ordinal);
                if (idx < 0)
                {
                    break;
                }

                var schemeSep = pos + idx;
                var afterScheme = schemeSep + 3;
                var validScheme = (schemeSep >= 4 && StartsWithAsciiIgnoreCase(span.Slice(schemeSep - 4, 4), "http"))
                    || (schemeSep >= 5 && StartsWithAsciiIgnoreCase(span.Slice(schemeSep - 5, 5), "https"));

                if (!validScheme)
                {
                    pos = afterScheme;
                    continue;
                }

                var p = afterScheme;
                var colonPos = -1;
                var atPos = -1;
                while (p < len)
                {
                    var c = span[p];
                    if (c is '/' or '?' or '#' or ' ' or '\t' or '\r' or '\n')
                    {
                        break;
                    }
                    if (c == ':' && colonPos < 0)
                    {
                        colonPos = p;
                    }
                    else if (c == '@')
                    {
                        atPos = p;
                        break;
                    }
                    p++;
                }

                if (colonPos > afterScheme && atPos > colonPos + 1)
                {
                    PushMappedSpan(afterScheme, atPos - 1, mapStarts, mapEnds, baseOffset, outSpans);
                }

                pos = Math.Max(p, afterScheme);
            }
        }

        // -------------------------------------------------------------------------
        // Bounded Multi-Pass Escape Decoding (up to MaxDecodePasses = 6, O(N))
        // -------------------------------------------------------------------------

        private static bool IsNHexAt(ReadOnlySpan<char> s, int start, int count)
        {
            if (start + count > s.Length)
            {
                return false;
            }

            for (var k = start; k < start + count; k++)
            {
                if (!IsHexChar(s[k]))
                {
                    return false;
                }
            }

            return true;
        }

        private static bool TryParseBracedUnicode(ReadOnlySpan<char> s, int braceIndex, out int closeBraceIndex, out int codePoint)
        {
            closeBraceIndex = -1;
            codePoint = 0;
            var length = s.Length;
            if (braceIndex >= length || s[braceIndex] != '{')
            {
                return false;
            }

            var p = braceIndex + 1;
            var sawZero = false;
            while (p < length && s[p] == '0')
            {
                sawZero = true;
                p++;
            }

            var sigStart = p;
            var sigDigits = 0;
            while (p < length && sigDigits < 6 && IsHexChar(s[p]))
            {
                p++;
                sigDigits++;
            }

            if ((!sawZero && sigDigits == 0) || p >= length || s[p] != '}')
            {
                return false;
            }

            var cp = sigDigits == 0
                ? 0
                : int.Parse(s.Slice(sigStart, sigDigits), NumberStyles.AllowHexSpecifier, CultureInfo.InvariantCulture);

            if (cp > 0x10FFFF)
            {
                return false;
            }

            closeBraceIndex = p;
            codePoint = cp;
            return true;
        }

        private static (string Text, int[] Starts, int[] Ends, bool Changed) DecodeOneMappedPass(
            string text,
            int[]? inStarts,
            int[]? inEnds,
            int baseOffset)
        {
            var span = text.AsSpan();
            var len = span.Length;
            var sb = new StringBuilder(len);
            var outStarts = new List<int>(len);
            var outEnds = new List<int>(len);
            var changed = false;
            var i = 0;

            int StartOf(int idx) => inStarts is not null ? inStarts[idx] : baseOffset + idx;
            int EndOf(int idx) => inEnds is not null ? inEnds[idx] : baseOffset + idx + 1;

            while (i < len)
            {
                var ch = span[i];

                if (ch == '\\')
                {
                    // Consume maximal contiguous backslash run in O(runLen) so 64K backslashes is strictly O(N)!
                    var j = i;
                    while (j < len && span[j] == '\\') j++;
                    var runLen = j - i;

                    if (j < len)
                    {
                        var next = span[j];
                        var hasUnescapedBackslash = (runLen % 2) == 1;

                        // Decode escape directly across the backslash run in one O(N) pass:
                        // - u{...}, uHHHH, xHH, /, ", ' decode regardless of backslash nesting depth
                        // - n/r/t/b/f decode ONLY when preceded by an odd backslash count (even backslashes escape each other, e.g. 64K backslashes + "n")
                        if (next is 'u' or 'U' && TryParseBracedUnicode(span, j + 1, out var closeBrace, out var bracedCp))
                        {
                            var s0 = StartOf(i);
                            var e0 = EndOf(closeBrace);
                            if (bracedCp > 0x10FFFF || bracedCp is >= 0xD800 and <= 0xDFFF)
                            {
                                sb.Append('\uFFFD');
                                outStarts.Add(s0);
                                outEnds.Add(e0);
                            }
                            else if (bracedCp <= 0xFFFF)
                            {
                                sb.Append((char)bracedCp);
                                outStarts.Add(s0);
                                outEnds.Add(e0);
                            }
                            else
                            {
                                var pair = char.ConvertFromUtf32(bracedCp);
                                for (var c = 0; c < pair.Length; c++)
                                {
                                    sb.Append(pair[c]);
                                    outStarts.Add(s0);
                                    outEnds.Add(e0);
                                }
                            }
                            changed = true;
                            i = closeBrace + 1;
                            continue;
                        }

                        if (next is 'u' or 'U' && IsNHexAt(span, j + 1, 4))
                        {
                            var cu = int.Parse(span.Slice(j + 1, 4), NumberStyles.AllowHexSpecifier, CultureInfo.InvariantCulture);
                            if (cu is >= 0xD800 and <= 0xDBFF
                                && j + 10 < len
                                && span[j + 5] == '\\'
                                && span[j + 6] is 'u' or 'U'
                                && IsNHexAt(span, j + 7, 4))
                            {
                                var lo = int.Parse(span.Slice(j + 7, 4), NumberStyles.AllowHexSpecifier, CultureInfo.InvariantCulture);
                                if (lo is >= 0xDC00 and <= 0xDFFF)
                                {
                                    var combined = 0x10000 + ((cu - 0xD800) << 10) + (lo - 0xDC00);
                                    var pair = char.ConvertFromUtf32(combined);
                                    var s0 = StartOf(i);
                                    var e0 = EndOf(j + 10);
                                    for (var c = 0; c < pair.Length; c++)
                                    {
                                        sb.Append(pair[c]);
                                        outStarts.Add(s0);
                                        outEnds.Add(e0);
                                    }
                                    changed = true;
                                    i = j + 11;
                                    continue;
                                }
                            }

                            var emitted = cu is >= 0xD800 and <= 0xDFFF ? '\uFFFD' : (char)cu;
                            sb.Append(emitted);
                            outStarts.Add(StartOf(i));
                            outEnds.Add(EndOf(j + 4));
                            changed = true;
                            i = j + 5;
                            continue;
                        }

                        if (next is 'x' or 'X' && IsNHexAt(span, j + 1, 2))
                        {
                            var cp = (HexValue(span[j + 1]) << 4) | HexValue(span[j + 2]);
                            sb.Append((char)cp);
                            outStarts.Add(StartOf(i));
                            outEnds.Add(EndOf(j + 2));
                            changed = true;
                            i = j + 3;
                            continue;
                        }

                        if (next is '/' or '"' or '\'')
                        {
                            sb.Append(next);
                            outStarts.Add(StartOf(i));
                            outEnds.Add(EndOf(j));
                            changed = true;
                            i = j + 1;
                            continue;
                        }

                        if (hasUnescapedBackslash && next is 'n' or 'r' or 't' or 'b' or 'f')
                        {
                            var mapped = next switch
                            {
                                'n' => '\n',
                                'r' => '\r',
                                't' => '\t',
                                'b' => '\b',
                                _ => '\f',
                            };
                            sb.Append(mapped);
                            outStarts.Add(StartOf(i));
                            outEnds.Add(EndOf(j));
                            changed = true;
                            i = j + 1;
                            continue;
                        }
                    }

                    // Copy whole non-escape backslash run verbatim in O(runLen)
                    sb.Append(span.Slice(i, runLen));
                    for (var k = i; k < j; k++)
                    {
                        outStarts.Add(StartOf(k));
                        outEnds.Add(EndOf(k));
                    }
                    i = j;
                    continue;
                }

                if (ch == '%' && IsValidPercentAt(span, i))
                {
                    var b0 = (HexValue(span[i + 1]) << 4) | HexValue(span[i + 2]);
                    if (b0 < 0x80)
                    {
                        sb.Append((char)b0);
                        outStarts.Add(StartOf(i));
                        outEnds.Add(EndOf(i + 2));
                        changed = true;
                        i += 3;
                    }
                    else
                    {
                        var runStart = i;
                        var rawBytes = new List<byte>();
                        while (i < len && IsValidPercentAt(span, i))
                        {
                            var b = (HexValue(span[i + 1]) << 4) | HexValue(span[i + 2]);
                            if (b < 0x80) break;
                            rawBytes.Add((byte)b);
                            i += 3;
                        }

                        var decodedRun = Encoding.UTF8.GetString(rawBytes.ToArray());
                        var s0 = StartOf(runStart);
                        var e0 = EndOf(i - 1);
                        for (var c = 0; c < decodedRun.Length; c++)
                        {
                            sb.Append(decodedRun[c]);
                            outStarts.Add(s0);
                            outEnds.Add(e0);
                        }
                        changed = true;
                    }
                    continue;
                }

                var plainStart = i;
                i++;
                while (i < len && span[i] != '\\' && span[i] != '%') i++;
                sb.Append(span.Slice(plainStart, i - plainStart));
                for (var k = plainStart; k < i; k++)
                {
                    outStarts.Add(StartOf(k));
                    outEnds.Add(EndOf(k));
                }
            }

            return (sb.ToString(), outStarts.ToArray(), outEnds.ToArray(), changed);
        }

        private static bool ContainsPotentialDecodableEscape(ReadOnlySpan<char> span)
        {
            var len = span.Length;
            for (var i = 0; i < len; i++)
            {
                var ch = span[i];
                if (ch == '%' && IsValidPercentAt(span, i))
                {
                    return true;
                }
                if (ch == '\\')
                {
                    var j = i;
                    while (j < len && span[j] == '\\') j++;
                    if (j < len)
                    {
                        var next = span[j];
                        if (next is '/' or '"' or '\'' or 'n' or 'r' or 't' or 'b' or 'f'
                            || (next is 'x' or 'X' && IsNHexAt(span, j + 1, 2))
                            || (next is 'u' or 'U' && (IsNHexAt(span, j + 1, 4) || TryParseBracedUnicode(span, j + 1, out _, out _))))
                        {
                            return true;
                        }
                    }
                    i = j - 1;
                }
            }

            return false;
        }

        private static void ScanDecodePasses(
            string text,
            int[]? mapStarts,
            int[]? mapEnds,
            int baseOffset,
            List<string> expandedSecrets,
            List<SpanRange> outSpans,
            ref bool exceededDepth,
            int remainingDepth)
        {
            if (remainingDepth <= 0 || !ContainsPotentialDecodableEscape(text.AsSpan()))
            {
                return;
            }

            var curText = text;
            var curStarts = mapStarts;
            var curEnds = mapEnds;
            var curBase = baseOffset;

            for (var pass = 0; pass < remainingDepth; pass++)
            {
                if (!ContainsPotentialDecodableEscape(curText.AsSpan()))
                {
                    return;
                }

                var (nextText, nextStarts, nextEnds, changed) = DecodeOneMappedPass(curText, curStarts, curEnds, curBase);
                if (!changed || string.Equals(nextText, curText, StringComparison.Ordinal))
                {
                    return;
                }

                CollectCleanSpans(nextText, nextStarts, nextEnds, 0, expandedSecrets, outSpans);

                // If decoding materialized ANSI/C1 escapes (e.g. `s\x1b[31m%1\x1b[31mb[31mk_test_SECRET99`), run ANSI/NFA check too!
                if (ContainsAnsiOrC1(nextText.AsSpan()))
                {
                    var (decClean, decToNextStart, decToNextEnd) = SanitizeWithReverseMap(nextText, buildMap: true);
                    if (decClean.Length > 0 && decToNextStart is not null && decToNextEnd is not null)
                    {
                        var mappedStarts = new int[decClean.Length];
                        var mappedEnds = new int[decClean.Length];
                        for (var k = 0; k < decClean.Length; k++)
                        {
                            mappedStarts[k] = nextStarts[decToNextStart[k]];
                            mappedEnds[k] = nextEnds[decToNextEnd[k] - 1];
                        }

                        CollectCleanSpans(decClean, mappedStarts, mappedEnds, 0, expandedSecrets, outSpans);
                        ScanDecodePasses(decClean, mappedStarts, mappedEnds, 0, expandedSecrets, outSpans, ref exceededDepth, remainingDepth - pass - 1);
                        if (exceededDepth)
                        {
                            return;
                        }
                    }

                    var nfaLocalSpans = new List<SpanRange>();
                    ScanRawEscNfa(nextText, nfaLocalSpans);
                    for (var sIdx = 0; sIdx < nfaLocalSpans.Count; sIdx++)
                    {
                        var sp = nfaLocalSpans[sIdx];
                        if (sp.Start >= 0 && sp.End > sp.Start && sp.End <= nextText.Length)
                        {
                            outSpans.Add(new SpanRange(nextStarts[sp.Start], nextEnds[sp.End - 1]));
                        }
                    }
                }

                curText = nextText;
                curStarts = nextStarts;
                curEnds = nextEnds;
                curBase = 0;
            }

            // Probe one extra pass to enforce fail-closed depth bound (> MaxDecodePasses)
            if (ContainsPotentialDecodableEscape(curText.AsSpan()))
            {
                var (probeText, _, _, probeChanged) = DecodeOneMappedPass(curText, curStarts, curEnds, curBase);
                if (probeChanged && !string.Equals(probeText, curText, StringComparison.Ordinal))
                {
                    exceededDepth = true;
                }
            }
        }

        // -------------------------------------------------------------------------
        // Single-Pass O(N) / O(1)-RAM Shift-Or Optional-CSI Bitmask NFA
        // -------------------------------------------------------------------------

        private static NfaTablesData BuildNfaTables()
        {
            var keywords = new[]
            {
                // 0..9: Paymos prefixed tokens
                "pk_live_",
                "pk_test_",
                "rk_live_",
                "rk_test_",
                "sk_live_",
                "sk_test_",
                "rs_live_",
                "rs_test_",
                WebhookPrefix,
                "wgt_",
                // 10..13: Auth schemes
                "hmac-sha256",
                "bearer",
                "basic",
                "token",
                // 14: Webhook v1 prefix
                "v1",
            };

            var lengths = new int[NfaKeywordCount];
            var acceptBits = new int[NfaKeywordCount];
            var charMasks = new int[NfaKeywordCount][];
            var activeLists = new List<int>[128];

            for (var k = 0; k < NfaKeywordCount; k++)
            {
                var kw = keywords[k];
                lengths[k] = kw.Length;
                acceptBits[k] = 1 << (kw.Length - 1);
                var map = new int[128];
                for (var b = 0; b < kw.Length; b++)
                {
                    var code = kw[b];
                    map[code] |= 1 << b;
                }
                charMasks[k] = map;

                for (var code = 0; code < 128; code++)
                {
                    if (map[code] != 0)
                    {
                        activeLists[code] ??= new List<int>();
                        activeLists[code].Add(k);
                    }
                }
            }

            var activeByByte = new int[128][];
            for (var code = 0; code < 128; code++)
            {
                activeByByte[code] = activeLists[code]?.ToArray() ?? Array.Empty<int>();
            }

            return new NfaTablesData
            {
                Keywords = keywords,
                Lengths = lengths,
                AcceptBits = acceptBits,
                CharMasks = charMasks,
                ActiveByByte = activeByByte,
            };
        }

        private static bool HasNoNonIgnorableIntermediates(ReadOnlySpan<char> raw, int paramEnd, int interEnd)
        {
            for (var k = paramEnd; k < interEnd; k++)
            {
                if (!IsIgnorableEscInnerControl(raw[k])) return false;
            }
            return true;
        }

        private static bool HasNoNonIgnorableParams(ReadOnlySpan<char> raw, int paramStart, int paramEnd)
        {
            for (var k = paramStart; k < paramEnd; k++)
            {
                if (!IsIgnorableEscInnerControl(raw[k])) return false;
            }
            return true;
        }

        private static bool IsSgrCsi(ReadOnlySpan<char> raw, int paramStart, int paramEnd, int interEnd, int finalPos, char finalCh)
        {
            if (finalPos == -1 || finalCh != 'm' || !HasNoNonIgnorableIntermediates(raw, paramEnd, interEnd))
            {
                return false;
            }

            for (var k = paramStart; k < paramEnd; k++)
            {
                var c = raw[k];
                if (IsIgnorableEscInnerControl(c)) continue;
                if (c is not ((>= '0' and <= '9') or ';' or ':' or '?'))
                {
                    return false;
                }
            }

            return true;
        }

        private static bool IsStandardStripCsi(ReadOnlySpan<char> raw, int paramStart, int paramEnd, int interEnd, int finalPos, char finalCh)
        {
            if (finalPos == -1 || !HasNoNonIgnorableIntermediates(raw, paramEnd, interEnd))
            {
                return false;
            }

            if (finalCh == 'm')
            {
                for (var k = paramStart; k < paramEnd; k++)
                {
                    var c = raw[k];
                    if (IsIgnorableEscInnerControl(c)) continue;
                    if (c is not ((>= '0' and <= '9') or ';' or ':' or '?')) return false;
                }
                return true;
            }

            if (finalCh is 'K' or 'J')
            {
                for (var k = paramStart; k < paramEnd; k++)
                {
                    var c = raw[k];
                    if (IsIgnorableEscInnerControl(c)) continue;
                    if (c is not ((>= '0' and <= '9') or ';' or '?')) return false;
                }
                return true;
            }

            if (finalCh is 'H' or 'f')
            {
                for (var k = paramStart; k < paramEnd; k++)
                {
                    var c = raw[k];
                    if (IsIgnorableEscInnerControl(c)) continue;
                    if (c is not ((>= '0' and <= '9') or ';')) return false;
                }
                return true;
            }

            if (finalCh is 'h' or 'l')
            {
                var firstIdx = paramStart;
                while (firstIdx < paramEnd && IsIgnorableEscInnerControl(raw[firstIdx])) firstIdx++;
                if (firstIdx >= paramEnd || raw[firstIdx] != '?') return false;
                for (var k = firstIdx + 1; k < paramEnd; k++)
                {
                    var c = raw[k];
                    if (IsIgnorableEscInnerControl(c)) continue;
                    if (c is not ((>= '0' and <= '9') or ';')) return false;
                }
                return true;
            }

            return false;
        }

        private static void NfaFeedByte(
            int byteOrd,
            int rawPos,
            bool allowSeed,
            bool allowAuthSeed,
            bool optional,
            Span<int> masks,
            int[][] starts,
            List<(int KwIdx, int MatchStart)> acceptedOut)
        {
            acceptedOut.Clear();
            var lower = byteOrd is >= 'A' and <= 'Z' ? byteOrd + 32 : byteOrd;
            if (lower is < 0 or >= 128)
            {
                if (!optional)
                {
                    masks.Clear();
                }
                return;
            }

            var activeList = NfaTables.ActiveByByte[lower];
            if (activeList.Length == 0)
            {
                if (!optional)
                {
                    masks.Clear();
                }
                return;
            }

            var charMasks = NfaTables.CharMasks;
            var lengths = NfaTables.Lengths;
            var acceptBits = NfaTables.AcceptBits;

            if (optional)
            {
                for (var idx = 0; idx < activeList.Length; idx++)
                {
                    var k = activeList[idx];
                    var oldMask = masks[k];
                    var seed = (allowSeed || (k is >= 10 and <= 13 && allowAuthSeed)) ? 1 : 0;
                    if (oldMask == 0 && seed == 0) continue;

                    var advMask = ((oldMask << 1) | seed) & charMasks[k][lower];
                    if (advMask == 0) continue;

                    var kwLen = lengths[k];
                    var stArr = starts[k];
                    for (var b = kwLen - 1; b >= 0; b--)
                    {
                        var bit = 1 << b;
                        if ((advMask & bit) != 0)
                        {
                            var candStart = b == 0 ? rawPos : stArr[b - 1];
                            if ((oldMask & bit) != 0)
                            {
                                if (candStart < stArr[b]) stArr[b] = candStart;
                            }
                            else
                            {
                                stArr[b] = candStart;
                            }
                        }
                    }

                    masks[k] = oldMask | advMask;
                    if ((advMask & acceptBits[k]) != 0)
                    {
                        acceptedOut.Add((k, stArr[kwLen - 1]));
                    }
                }
                return;
            }

            for (var k = 0; k < NfaKeywordCount; k++)
            {
                var oldMask = masks[k];
                var cm = charMasks[k][lower];
                if (cm == 0)
                {
                    masks[k] = 0;
                    continue;
                }

                var seed = (allowSeed || (k is >= 10 and <= 13 && allowAuthSeed)) ? 1 : 0;
                if (oldMask == 0 && seed == 0)
                {
                    continue;
                }

                var advMask = ((oldMask << 1) | seed) & cm;
                if (advMask == 0)
                {
                    masks[k] = 0;
                    continue;
                }

                var kwLen = lengths[k];
                var stArr = starts[k];
                for (var b = kwLen - 1; b >= 0; b--)
                {
                    var bit = 1 << b;
                    if ((advMask & bit) != 0)
                    {
                        stArr[b] = b == 0 ? rawPos : stArr[b - 1];
                    }
                }

                masks[k] = advMask;
                if ((advMask & acceptBits[k]) != 0)
                {
                    acceptedOut.Add((k, stArr[kwLen - 1]));
                }
            }
        }

        private static void NfaMergeMasks(Span<int> masks, int[][] starts, ReadOnlySpan<int> savedMasks, int[][] savedStarts)
        {
            for (var k = 0; k < NfaKeywordCount; k++)
            {
                var diff = savedMasks[k] & ~masks[k];
                var both = savedMasks[k] & masks[k];
                if (diff != 0 || both != 0)
                {
                    var kwLen = NfaTables.Lengths[k];
                    for (var b = 0; b < kwLen; b++)
                    {
                        var bit = 1 << b;
                        if ((diff & bit) != 0)
                        {
                            starts[k][b] = savedStarts[k][b];
                        }
                        else if ((both & bit) != 0 && savedStarts[k][b] < starts[k][b])
                        {
                            starts[k][b] = savedStarts[k][b];
                        }
                    }
                    masks[k] |= savedMasks[k];
                }
            }
        }

        private static void NfaFlushSecret(NfaTailState st, List<SpanRange> rawSpans)
        {
            if (st.InSecret && st.SecretHasTail && st.SecretEnd > st.SecretStart)
            {
                var tailStr = st.SecretTailBuf.ToString();
                var isMasked = st.SecretIsPk
                    ? IsMaskedPublicKeyTail(tailStr.AsSpan())
                    : IsAllAsterisks(tailStr.AsSpan());
                if (!isMasked)
                {
                    rawSpans.Add(new SpanRange(st.SecretStart, st.SecretEnd));
                }
            }

            st.InSecret = false;
            st.SecretStart = -1;
            st.SecretEnd = -1;
            st.SecretHasTail = false;
            st.SecretIsPk = false;
            st.SecretTailBuf.Clear();
        }

        private static void NfaResetAuthToken(NfaTailState st)
        {
            st.AuthQuote = '\0';
            st.AuthEscQuote = false;
            st.AuthTokStart = -1;
            st.AuthTokEnd = -1;
            st.AuthEscTokenStart = -1;
            st.AuthTokBuf.Clear();
            st.AuthTokOverflow = false;
            st.AuthTokLastChar = '\0';
            st.AuthTokPrevChar = '\0';
            st.AuthTokEqCount = 0;
            st.AuthInParamValue = false;
            st.AuthParamHadBwsBeforeEq = false;
            st.AuthSkippingChallengeValue = false;
            st.AuthSkipQuote = '\0';
            st.AuthSkipEscQuote = false;
        }

        private static void NfaFlushAuth(NfaTailState st, char stopChar, List<SpanRange> rawSpans)
        {
            if (st.AuthState is 3 or 4 or 5
                && st.AuthTokStart >= 0
                && st.AuthTokEnd > st.AuthTokStart)
            {
                var tokBuf = st.AuthTokBuf.ToString();
                if (!string.Equals(tokBuf, Redacted, StringComparison.Ordinal))
                {
                    var isChallenge = st.AuthInChallengeHeader
                        && st.AuthIsChallengeEligibleScheme
                        && !st.AuthHasNonWsSep
                        && !st.AuthTokOverflow
                        && st.AuthQuote == '\0'
                        && !st.AuthInParamValue
                        && stopChar == '"'
                        && IsChallengeParamNameEq(tokBuf.AsSpan());

                    var isProse = !st.AuthHasNonWsSep
                        && !st.AuthTokOverflow
                        && st.AuthQuote == '\0'
                        && !st.AuthInParamValue
                        && st.AuthTokEqCount == 0
                        && IsKnownAuthProseWord(tokBuf.AsSpan());

                    if (!isChallenge && !isProse)
                    {
                        rawSpans.Add(new SpanRange(st.AuthTokStart, st.AuthTokEnd));
                    }
                }
            }

            NfaResetAuthToken(st);
        }

        private static void NfaFlushV1(NfaTailState st, char stopCh, List<SpanRange> rawSpans)
        {
            if (st.V1State == 3
                && st.V1HexCount is >= 16 and <= 128
                && st.V1Start >= 0
                && st.V1End > st.V1Start)
            {
                var badFollow = stopCh == '_' || IsHexChar(stopCh);
                if (!badFollow)
                {
                    rawSpans.Add(new SpanRange(st.V1Start, st.V1End));
                }
            }

            st.V1State = 0;
            st.V1KeyQuote = '\0';
            st.V1KeyEscQuote = false;
            st.V1HexCount = 0;
            st.V1EscHexCredit = 0;
            st.V1Start = -1;
            st.V1End = -1;
        }

        private static void NfaHandleAccepted(
            NfaTailState st,
            List<(int KwIdx, int MatchStart)> accepted,
            int nextPos,
            ReadOnlySpan<char> raw,
            int hdrChallengeTokenStart,
            List<SpanRange> rawSpans)
        {
            for (var idx = 0; idx < accepted.Count; idx++)
            {
                var (kwIdx, matchStart) = accepted[idx];
                if (kwIdx <= 9)
                {
                    if (!st.InSecret)
                    {
                        st.InSecret = true;
                        st.SecretStart = matchStart;
                        st.SecretEnd = nextPos;
                        st.SecretHasTail = false;
                        st.SecretIsPk = kwIdx is 0 or 1;
                        st.SecretTailBuf.Clear();
                    }
                    else
                    {
                        st.SecretEnd = nextPos;
                    }
                }
                else if (kwIdx <= 13)
                {
                    st.PrevAuthAccept = true;
                    if (st.AuthState is 3 or 4 or 5 && st.AuthTokStart >= 0 && st.AuthTokEnd > st.AuthTokStart)
                    {
                        NfaFlushAuth(st, '\0', rawSpans);
                    }

                    if (st.AuthState is 0 or 3 or 4 or 5 or 6)
                    {
                        st.AuthState = 1;
                        st.AuthIsChallengeEligibleScheme = kwIdx is 11 or 12; // bearer or basic
                        st.AuthInChallengeHeader = hdrChallengeTokenStart != -1 && matchStart == hdrChallengeTokenStart;
                        st.AuthHasNonWsSep = false;
                        st.AuthInCommaList = false;
                        st.AuthQuote = '\0';
                        st.AuthEscQuote = false;
                        st.AuthSchemeQuote = '\0';
                        st.AuthSchemeEscQuote = false;
                        st.AuthSchemeOpenQuote = '\0';
                        NfaResetAuthToken(st);
                        if (matchStart > 0 && raw[matchStart - 1] is '"' or '\'')
                        {
                            var bsCount = CountPrecedingBackslashes(raw, matchStart - 1);
                            st.AuthSchemeQuote = raw[matchStart - 1];
                            st.AuthSchemeEscQuote = (bsCount % 2) == 1;
                            if (!st.AuthSchemeEscQuote)
                            {
                                st.AuthSchemeOpenQuote = raw[matchStart - 1];
                            }
                        }
                    }
                }
                else if (kwIdx == 14 && st.V1State == 0)
                {
                    st.V1State = 1;
                    st.V1HexCount = 0;
                    st.V1EscHexCredit = 0;
                    st.V1Start = -1;
                    st.V1End = -1;
                    st.V1KeyQuote = '\0';
                    st.V1KeyEscQuote = false;
                    if (matchStart > 0 && raw[matchStart - 1] is '"' or '\'')
                    {
                        st.V1KeyQuote = raw[matchStart - 1];
                        st.V1KeyEscQuote = matchStart >= 2 && raw[matchStart - 2] == '\\';
                    }
                }
            }
        }

        private static void NfaUpdateHeaderState(
            ref int hdrPhase,
            StringBuilder hdrWord,
            ref bool hdrOverflow,
            ref bool hdrSawOpenQuote,
            ref int hdrChallengeTokenStart,
            int pos,
            char ch,
            char rawCh)
        {
            if (rawCh < '\x20' && rawCh != '\t')
            {
                hdrPhase = 0;
                hdrWord.Clear();
                hdrOverflow = false;
                hdrSawOpenQuote = false;
                hdrChallengeTokenStart = -1;
                return;
            }

            if (hdrPhase == 2)
            {
                if (ch is ' ' or '\t') return;
                if (!hdrSawOpenQuote && ch is '"' or '\'')
                {
                    hdrSawOpenQuote = true;
                    return;
                }
                if (IsWordChar(ch) || ch == '-')
                {
                    hdrChallengeTokenStart = pos;
                    hdrPhase = 0;
                    hdrWord.Clear();
                    hdrWord.Append(ch is >= 'A' and <= 'Z' ? (char)(ch + 32) : ch);
                    hdrOverflow = false;
                    hdrSawOpenQuote = false;
                    return;
                }

                hdrPhase = 0;
                hdrWord.Clear();
                hdrOverflow = false;
                hdrSawOpenQuote = false;
                hdrChallengeTokenStart = -1;
                return;
            }

            if (hdrPhase == 1)
            {
                if (ch is ' ' or '\t' or '"' or '\'' or '\\') return;
                if (ch == ':')
                {
                    var w = hdrWord.ToString();
                    if (!hdrOverflow && (w == "www-authenticate" || w == "proxy-authenticate"))
                    {
                        hdrPhase = 2;
                        hdrSawOpenQuote = false;
                        hdrChallengeTokenStart = -1;
                    }
                    else
                    {
                        hdrPhase = 0;
                        hdrChallengeTokenStart = -1;
                    }
                    hdrWord.Clear();
                    hdrOverflow = false;
                    return;
                }

                hdrPhase = 0;
                hdrChallengeTokenStart = -1;
                hdrWord.Clear();
                hdrOverflow = false;
                if (IsWordChar(ch) || ch == '-')
                {
                    hdrWord.Append(ch is >= 'A' and <= 'Z' ? (char)(ch + 32) : ch);
                }
                return;
            }

            if (IsWordChar(ch) || ch == '-')
            {
                if (hdrWord.Length < 24)
                {
                    hdrWord.Append(ch is >= 'A' and <= 'Z' ? (char)(ch + 32) : ch);
                }
                else
                {
                    hdrOverflow = true;
                }
                return;
            }

            if (ch == ':')
            {
                var w = hdrWord.ToString();
                if (!hdrOverflow && (w == "www-authenticate" || w == "proxy-authenticate"))
                {
                    hdrPhase = 2;
                    hdrSawOpenQuote = false;
                    hdrChallengeTokenStart = -1;
                }
                else
                {
                    hdrChallengeTokenStart = -1;
                }
                hdrWord.Clear();
                hdrOverflow = false;
                return;
            }

            if (hdrWord.Length > 0 && ch is ' ' or '\t' or '"' or '\'')
            {
                hdrPhase = 1;
                return;
            }

            hdrWord.Clear();
            hdrOverflow = false;
            hdrChallengeTokenStart = -1;
        }

        private static void NfaAdvanceTailByteFromEsc(NfaTailState st, int seqStart, int pos, char ch, bool allowAuthEscStart)
        {
            var nextPos = pos + 1;

            if (st.InSecret)
            {
                var isTokenChar = ch is >= '\x21' and <= '\x7E'
                    && ch is not (',' or '"' or '\'' or '}' or ']' or ';' or '\\' or '<' or '>');
                if (isTokenChar)
                {
                    st.SecretHasTail = true;
                    st.SecretEnd = nextPos;
                    if (st.SecretTailBuf.Length < 24)
                    {
                        st.SecretTailBuf.Append(ch);
                    }
                }
            }

            if (st.AuthState == 1)
            {
                if (st.AuthSchemeQuote != '\0' && ch == st.AuthSchemeQuote && !st.AuthSchemeEscQuote)
                {
                    st.AuthSchemeQuote = '\0';
                    st.AuthSchemeOpenQuote = '\0';
                }
                else if (ch is ' ' or '\t')
                {
                    st.AuthState = 2;
                }
                else if (ch is '=' or '+' or ':')
                {
                    st.AuthState = 2;
                    st.AuthHasNonWsSep = true;
                }
            }
            else if (st.AuthState == 2)
            {
                if (ch is '=' or '+' or ':')
                {
                    st.AuthHasNonWsSep = true;
                    st.AuthEscTokenStart = -1;
                }
                else if (allowAuthEscStart
                    && st.AuthEscTokenStart == -1
                    && ch is >= '\x21' and <= '\x7E'
                    && ch is not (',' or '}' or ']' or ';' or '"' or '\'' or '\\'))
                {
                    // Remember start of ESC-swallowed leading token byte (e.g. `HMAC-SHA\x1b[256:SECRET99`, `Bearer\x1b SECRET99`)
                    st.AuthEscTokenStart = seqStart;
                }
            }
            else if (st.AuthState == 3 && st.AuthTokStart >= 0)
            {
                if (ch is >= '\x21' and <= '\x7E' && ch is not (',' or '}' or ']' or ';' or '\\'))
                {
                    st.AuthTokEnd = nextPos;
                }
            }

            if (st.V1State == 1)
            {
                if (st.V1KeyQuote != '\0')
                {
                    if (!st.V1KeyEscQuote && ch == st.V1KeyQuote)
                    {
                        st.V1KeyQuote = '\0';
                    }
                }
                else if (ch is '=' or ':')
                {
                    st.V1State = 2;
                    st.V1EscHexCredit = 0;
                }
            }
            else if (st.V1State == 2)
            {
                if (IsHexChar(ch))
                {
                    st.V1EscHexCredit++;
                    if (st.V1Start == -1) st.V1Start = seqStart;
                }
            }
            else if (st.V1State == 3)
            {
                if (IsHexChar(ch))
                {
                    st.V1HexCount++;
                    st.V1End = nextPos;
                }
            }
        }

        private static int NfaAdvanceTailByte(
            NfaTailState st,
            ReadOnlySpan<char> raw,
            int pos,
            char ch,
            List<SpanRange> rawSpans)
        {
            var len = raw.Length;
            var nextPos = pos + 1;

            if (st.InSecret)
            {
                var isTokenChar = ch is >= '\x21' and <= '\x7E'
                    && ch is not (',' or '"' or '\'' or '}' or ']' or ';' or '\\' or '<' or '>');
                if (isTokenChar)
                {
                    st.SecretHasTail = true;
                    st.SecretEnd = nextPos;
                    if (st.SecretTailBuf.Length < 24)
                    {
                        st.SecretTailBuf.Append(ch);
                    }
                }
                else
                {
                    NfaFlushSecret(st, rawSpans);
                }
            }

            if (st.AuthState == 1)
            {
                if (st.AuthSchemeQuote != '\0' && ch == st.AuthSchemeQuote && !st.AuthSchemeEscQuote)
                {
                    st.AuthSchemeQuote = '\0';
                    st.AuthSchemeOpenQuote = '\0';
                }
                else if (st.AuthSchemeQuote != '\0' && st.AuthSchemeEscQuote && ch == '\\' && pos + 1 < len && raw[pos + 1] == st.AuthSchemeQuote)
                {
                    st.AuthSchemeQuote = '\0';
                    st.AuthSchemeEscQuote = false;
                    st.AuthSchemeOpenQuote = '\0';
                    nextPos = pos + 2;
                }
                else if (st.AuthSchemeQuote == '\0' && ch is '"' or '\'')
                {
                    // Closing quote of an ANSI-prefixed quoted scheme (e.g. `"\x1b[31mBasic" id="SECRET99"`)
                    st.AuthSchemeOpenQuote = '\0';
                }
                else if (ch is ' ' or '\t')
                {
                    st.AuthState = 2;
                }
                else if (ch is '=' or '+' or ':')
                {
                    st.AuthState = 2;
                    st.AuthHasNonWsSep = true;
                }
                else
                {
                    st.AuthState = 0;
                }
            }
            else if (st.AuthState == 2)
            {
                if (ch is ' ' or '\t')
                {
                    st.AuthEscTokenStart = -1;
                }
                else if (ch == ',' && st.AuthInCommaList)
                {
                    st.AuthEscTokenStart = -1;
                }
                else if (ch is '=' or '+' or ':')
                {
                    st.AuthHasNonWsSep = true;
                    st.AuthEscTokenStart = -1;
                }
                else if (ch == '\\' && pos + 1 < len && raw[pos + 1] is '"' or '\'')
                {
                    NfaResetAuthToken(st);
                    st.AuthQuote = raw[pos + 1];
                    st.AuthEscQuote = true;
                    st.AuthState = 3;
                    nextPos = pos + 2;
                }
                else if (ch is '"' or '\'')
                {
                    NfaResetAuthToken(st);
                    st.AuthQuote = ch;
                    st.AuthEscQuote = false;
                    st.AuthState = 3;
                }
                else if (ch is >= '\x21' and <= '\x7E' && ch is not (',' or '}' or ']' or ';' or '\\'))
                {
                    var escTokStart = st.AuthEscTokenStart;
                    st.AuthState = 3;
                    NfaResetAuthToken(st);
                    st.AuthTokStart = escTokStart >= 0 ? escTokStart : pos;
                    st.AuthTokEnd = nextPos;
                    st.AuthTokBuf.Append(ch);
                    st.AuthTokLastChar = ch;
                    st.AuthTokEqCount = ch == '=' ? 1 : 0;
                }
                else
                {
                    st.AuthState = 0;
                    st.AuthInCommaList = false;
                    st.AuthEscTokenStart = -1;
                }
            }
            else if (st.AuthState == 3)
            {
                if (st.AuthQuote != '\0')
                {
                    if (st.AuthTokStart == -1 && ch is ' ' or '\t')
                    {
                        // Leading whitespace inside quotes
                    }
                    else if ((ch < '\x20' && ch != '\t') || ch >= '\x7F')
                    {
                        NfaFlushAuth(st, ch, rawSpans);
                        st.AuthState = 0;
                    }
                    else if (st.AuthEscQuote && ch == '\\' && pos + 1 < len && raw[pos + 1] == st.AuthQuote)
                    {
                        var wasEmpty = st.AuthTokStart == -1;
                        nextPos = pos + 2;
                        if (st.AuthInParamValue)
                        {
                            st.AuthTokEnd = nextPos;
                            NfaFlushAuth(st, ch, rawSpans);
                            st.AuthState = 6;
                        }
                        else
                        {
                            NfaFlushAuth(st, ch, rawSpans);
                            if (wasEmpty)
                            {
                                st.AuthState = 1;
                                st.AuthQuote = '\0';
                                st.AuthEscQuote = false;
                                st.AuthHasNonWsSep = false;
                            }
                            else
                            {
                                st.AuthState = 0;
                            }
                        }
                    }
                    else if (!st.AuthEscQuote && ch == st.AuthQuote)
                    {
                        var wasEmpty = st.AuthTokStart == -1;
                        if (st.AuthInParamValue)
                        {
                            st.AuthTokEnd = nextPos;
                            NfaFlushAuth(st, ch, rawSpans);
                            st.AuthState = 6;
                        }
                        else
                        {
                            NfaFlushAuth(st, ch, rawSpans);
                            if (wasEmpty)
                            {
                                st.AuthState = 1;
                                st.AuthQuote = '\0';
                                st.AuthEscQuote = false;
                                st.AuthHasNonWsSep = false;
                            }
                            else
                            {
                                st.AuthState = 0;
                            }
                        }
                    }
                    else if (ch == '\\')
                    {
                        var escAdv = QuotedEscapeLen(raw, pos);
                        if (escAdv > 0)
                        {
                            if (st.AuthTokStart == -1) st.AuthTokStart = pos;
                            nextPos = pos + escAdv;
                            st.AuthTokEnd = nextPos;
                            if (st.AuthTokBuf.Length < 64)
                            {
                                st.AuthTokBuf.Append(raw.Slice(pos, escAdv));
                            }
                            else
                            {
                                st.AuthTokOverflow = true;
                            }
                        }
                        else
                        {
                            NfaFlushAuth(st, ch, rawSpans);
                            st.AuthState = 0;
                        }
                    }
                    else
                    {
                        if (st.AuthTokStart == -1) st.AuthTokStart = pos;
                        st.AuthTokEnd = nextPos;
                        if (st.AuthTokBuf.Length < 64) st.AuthTokBuf.Append(ch);
                        else st.AuthTokOverflow = true;
                    }
                }
                else
                {
                    var isWs = ch is ' ' or '\t';
                    var isHardDelim = ch < '\x20' || ch >= '\x7F' || ch is ',' or '}' or ']' or ';';
                    if (ch == ']' && st.AuthTokBuf.Length == 9 && string.Equals(st.AuthTokBuf.ToString(), "[REDACTED", StringComparison.Ordinal))
                    {
                        var afterIdx = pos + 1;
                        var afterDelim = afterIdx >= len
                            || raw[afterIdx] <= '\x20'
                            || raw[afterIdx] >= '\x7F'
                            || raw[afterIdx] is ',' or '}' or ']' or ';' or '"' or '\'' or '\\';
                        if (afterDelim)
                        {
                            st.AuthTokBuf.Append(']');
                        }
                        else
                        {
                            isHardDelim = false;
                        }
                    }

                    if (isWs)
                    {
                        var bufStr = st.AuthTokBuf.ToString();
                        if (!st.AuthInParamValue && !string.Equals(bufStr, Redacted, StringComparison.Ordinal))
                        {
                            if (st.AuthTokLastChar == '=' && st.AuthTokEqCount >= 1)
                            {
                                st.AuthState = 5;
                            }
                            else
                            {
                                st.AuthState = 4;
                            }
                        }
                        else
                        {
                            var wasParam = st.AuthInParamValue || st.AuthTokEqCount >= 1;
                            NfaFlushAuth(st, ch, rawSpans);
                            st.AuthState = wasParam ? 6 : 0;
                        }
                    }
                    else if (isHardDelim)
                    {
                        var wasParam = st.AuthInParamValue || st.AuthTokEqCount >= 1;
                        NfaFlushAuth(st, ch, rawSpans);
                        if (ch == ',' && wasParam)
                        {
                            st.AuthInCommaList = true;
                            st.AuthState = 2;
                        }
                        else
                        {
                            st.AuthInCommaList = false;
                            st.AuthState = 0;
                        }
                    }
                    else if (!st.AuthInParamValue
                        && (ch is '"' or '\'' || (ch == '\\' && pos + 1 < len && raw[pos + 1] is '"' or '\''))
                        && st.AuthTokLastChar == '='
                        && st.AuthTokEqCount >= 1)
                    {
                        var escValQuote = ch == '\\';
                        var valQuote = escValQuote ? raw[pos + 1] : ch;
                        var isOuterClose = !escValQuote && st.AuthSchemeOpenQuote != '\0' && valQuote == st.AuthSchemeOpenQuote;
                        var isAllowedChallenge = st.AuthInChallengeHeader
                            && st.AuthIsChallengeEligibleScheme
                            && !st.AuthHasNonWsSep
                            && !st.AuthTokOverflow
                            && st.AuthTokEqCount == 1
                            && valQuote == '"'
                            && IsChallengeParamNameEq(st.AuthTokBuf.ToString().AsSpan());

                        if (isAllowedChallenge)
                        {
                            NfaResetAuthToken(st);
                            st.AuthSkippingChallengeValue = true;
                            st.AuthSkipQuote = valQuote;
                            st.AuthSkipEscQuote = escValQuote;
                            st.AuthState = 6;
                            nextPos = pos + (escValQuote ? 2 : 1);
                        }
                        else if (isOuterClose)
                        {
                            NfaFlushAuth(st, ch, rawSpans);
                            st.AuthState = 0;
                        }
                        else
                        {
                            st.AuthQuote = valQuote;
                            st.AuthEscQuote = escValQuote;
                            st.AuthInParamValue = true;
                            nextPos = pos + (escValQuote ? 2 : 1);
                            st.AuthTokEnd = nextPos;
                        }
                    }
                    else if (ch is '"' or '\'' or '\\')
                    {
                        NfaFlushAuth(st, ch, rawSpans);
                        st.AuthState = 0;
                    }
                    else
                    {
                        st.AuthTokEnd = nextPos;
                        st.AuthTokPrevChar = st.AuthTokLastChar;
                        st.AuthTokLastChar = ch;
                        if (ch == '=') st.AuthTokEqCount++;
                        if (st.AuthTokBuf.Length < 64) st.AuthTokBuf.Append(ch);
                        else st.AuthTokOverflow = true;
                    }
                }
            }
            else if (st.AuthState == 4)
            {
                if (ch is ' ' or '\t')
                {
                    // remain in state 4
                }
                else if (ch == '=')
                {
                    st.AuthTokEnd = nextPos;
                    st.AuthTokPrevChar = st.AuthTokLastChar;
                    st.AuthTokLastChar = '=';
                    st.AuthTokEqCount++;
                    st.AuthParamHadBwsBeforeEq = true;
                    if (st.AuthTokBuf.Length < 64) st.AuthTokBuf.Append('=');
                    else st.AuthTokOverflow = true;
                    st.AuthState = 5;
                }
                else
                {
                    var wasParam = st.AuthTokEqCount >= 1;
                    NfaFlushAuth(st, ' ', rawSpans);
                    if (ch == ',' && wasParam)
                    {
                        st.AuthInCommaList = true;
                        st.AuthState = 2;
                    }
                    else
                    {
                        st.AuthInCommaList = false;
                        st.AuthState = 0;
                    }
                }
            }
            else if (st.AuthState == 5)
            {
                if (ch is ' ' or '\t')
                {
                    // remain in state 5
                }
                else if (ch == '=' && st.AuthTokLastChar == '=')
                {
                    // Multi-equals (`realm == "SECRET99"` / `realm === "SECRET99"`)
                    st.AuthTokEnd = nextPos;
                    st.AuthTokPrevChar = '=';
                    st.AuthTokLastChar = '=';
                    st.AuthTokEqCount++;
                    if (st.AuthTokBuf.Length < 64) st.AuthTokBuf.Append('=');
                    else st.AuthTokOverflow = true;
                }
                else if (ch is '"' or '\'' || (ch == '\\' && pos + 1 < len && raw[pos + 1] is '"' or '\''))
                {
                    var escValQuote = ch == '\\';
                    var valQuote = escValQuote ? raw[pos + 1] : ch;
                    var isOuterClose = !escValQuote && st.AuthSchemeOpenQuote != '\0' && valQuote == st.AuthSchemeOpenQuote;
                    var isAllowedChallenge = st.AuthInChallengeHeader
                        && st.AuthIsChallengeEligibleScheme
                        && !st.AuthHasNonWsSep
                        && !st.AuthTokOverflow
                        && st.AuthTokEqCount == 1
                        && valQuote == '"'
                        && IsChallengeParamNameEq(st.AuthTokBuf.ToString().AsSpan());

                    if (isAllowedChallenge)
                    {
                        NfaResetAuthToken(st);
                        st.AuthSkippingChallengeValue = true;
                        st.AuthSkipQuote = valQuote;
                        st.AuthSkipEscQuote = escValQuote;
                        st.AuthState = 6;
                        nextPos = pos + (escValQuote ? 2 : 1);
                    }
                    else if (isOuterClose)
                    {
                        NfaFlushAuth(st, ch, rawSpans);
                        st.AuthInCommaList = false;
                        st.AuthState = 0;
                    }
                    else
                    {
                        st.AuthState = 3;
                        st.AuthQuote = valQuote;
                        st.AuthEscQuote = escValQuote;
                        st.AuthInParamValue = true;
                        nextPos = pos + (escValQuote ? 2 : 1);
                        st.AuthTokEnd = nextPos;
                    }
                }
                else if (ch is > '\x20' and < '\x7F'
                    && ch is not (',' or '}' or ']' or ';' or '"' or '\'' or '\\'))
                {
                    var preserveProseAfterBase64Pad = false;
                    if (!st.AuthParamHadBwsBeforeEq && st.AuthTokEqCount >= 2)
                    {
                        var wordEnd = pos;
                        while (wordEnd < len
                            && raw[wordEnd] is > '\x20' and < '\x7F'
                            && raw[wordEnd] is not (',' or '}' or ']' or ';' or '"' or '\'' or '\\'))
                        {
                            wordEnd++;
                        }
                        if (IsKnownAuthProseWord(raw.Slice(pos, wordEnd - pos)))
                        {
                            preserveProseAfterBase64Pad = true;
                        }
                    }

                    if (preserveProseAfterBase64Pad)
                    {
                        NfaFlushAuth(st, ' ', rawSpans);
                        st.AuthInCommaList = false;
                        st.AuthState = 0;
                    }
                    else
                    {
                        var isAllowedChallenge = st.AuthInChallengeHeader
                            && st.AuthIsChallengeEligibleScheme
                            && !st.AuthHasNonWsSep
                            && !st.AuthTokOverflow
                            && st.AuthTokEqCount == 1
                            && IsChallengeParamNameEq(st.AuthTokBuf.ToString().AsSpan());

                        if (isAllowedChallenge)
                        {
                            NfaResetAuthToken(st);
                            st.AuthSkippingChallengeValue = true;
                            st.AuthSkipQuote = '\0';
                            st.AuthSkipEscQuote = false;
                            st.AuthState = 6;
                        }
                        else
                        {
                            st.AuthState = 3;
                            st.AuthQuote = '\0';
                            st.AuthEscQuote = false;
                            st.AuthInParamValue = true;
                            st.AuthTokEnd = nextPos;
                        }
                    }
                }
                else
                {
                    NfaFlushAuth(st, ch, rawSpans);
                    if (ch == ',')
                    {
                        st.AuthInCommaList = true;
                        st.AuthState = 2;
                    }
                    else
                    {
                        st.AuthInCommaList = false;
                        st.AuthState = 0;
                    }
                }
            }
            else if (st.AuthState == 6)
            {
                if (st.AuthSkippingChallengeValue)
                {
                    if (st.AuthSkipQuote != '\0')
                    {
                        if ((ch < '\x20' && ch != '\t') || ch >= '\x7F')
                        {
                            st.AuthSkippingChallengeValue = false;
                            st.AuthInCommaList = false;
                            st.AuthState = 0;
                        }
                        else if (st.AuthSkipEscQuote && ch == '\\' && pos + 1 < len && raw[pos + 1] == st.AuthSkipQuote)
                        {
                            st.AuthSkippingChallengeValue = false;
                            nextPos = pos + 2;
                        }
                        else if (!st.AuthSkipEscQuote && ch == st.AuthSkipQuote)
                        {
                            st.AuthSkippingChallengeValue = false;
                        }
                        else if (ch == '\\')
                        {
                            var escAdv = QuotedEscapeLen(raw, pos);
                            if (escAdv > 0) nextPos = pos + escAdv;
                            else
                            {
                                st.AuthSkippingChallengeValue = false;
                                st.AuthInCommaList = false;
                                st.AuthState = 0;
                            }
                        }
                    }
                    else if (ch == ',')
                    {
                        st.AuthSkippingChallengeValue = false;
                        st.AuthInCommaList = true;
                        st.AuthState = 2;
                    }
                    else if (ch is ' ' or '\t')
                    {
                        st.AuthSkippingChallengeValue = false;
                    }
                    else if (ch < '\x20' || ch >= '\x7F' || ch is '}' or ']' or ';' or '"' or '\'' or '\\')
                    {
                        st.AuthSkippingChallengeValue = false;
                        st.AuthInCommaList = false;
                        st.AuthState = 0;
                    }
                }
                else if (ch is ' ' or '\t')
                {
                    // Wait for comma before next auth-param
                }
                else if (ch == ',')
                {
                    st.AuthInCommaList = true;
                    st.AuthState = 2;
                }
                else
                {
                    st.AuthInCommaList = false;
                    st.AuthState = 0;
                }
            }

            if (st.V1State == 1)
            {
                if (st.V1KeyQuote != '\0')
                {
                    if (!st.V1KeyEscQuote && ch == st.V1KeyQuote)
                    {
                        st.V1KeyQuote = '\0';
                    }
                    else if (st.V1KeyEscQuote && ch == '\\' && pos + 1 < len && raw[pos + 1] == st.V1KeyQuote)
                    {
                        st.V1KeyQuote = '\0';
                        st.V1KeyEscQuote = false;
                        nextPos = pos + 2;
                    }
                    else
                    {
                        st.V1State = 0;
                        st.V1KeyQuote = '\0';
                        st.V1KeyEscQuote = false;
                    }
                }
                else if (ch is ' ' or '\t')
                {
                    // whitespace between key and separator
                }
                else if (ch is '=' or ':')
                {
                    st.V1State = 2;
                    st.V1EscHexCredit = 0;
                    st.V1Start = -1;
                }
                else
                {
                    st.V1State = 0;
                }
            }
            else if (st.V1State == 2)
            {
                if (ch is '=' or ':' or ' ' or '\t' or '"' or '\'')
                {
                    st.V1EscHexCredit = 0;
                    st.V1Start = -1;
                }
                else if (ch == '\\' && pos + 1 < len && raw[pos + 1] is '"' or '\'')
                {
                    st.V1EscHexCredit = 0;
                    st.V1Start = -1;
                    nextPos = pos + 2;
                }
                else if (IsHexChar(ch))
                {
                    st.V1State = 3;
                    st.V1HexCount = 1 + st.V1EscHexCredit;
                    if (st.V1Start == -1) st.V1Start = pos;
                    st.V1EscHexCredit = 0;
                    st.V1End = nextPos;
                }
                else
                {
                    st.V1State = 0;
                    st.V1EscHexCredit = 0;
                    st.V1Start = -1;
                }
            }
            else if (st.V1State == 3)
            {
                if (IsHexChar(ch))
                {
                    st.V1HexCount++;
                    st.V1End = nextPos;
                }
                else
                {
                    NfaFlushV1(st, ch, rawSpans);
                }
            }

            return nextPos;
        }

        private static void ScanRawEscNfa(string rawStr, List<SpanRange> rawSpans)
        {
            var raw = rawStr.AsSpan();
            var len = raw.Length;
            if (len == 0)
            {
                return;
            }

            Span<int> masks = stackalloc int[NfaKeywordCount];
            Span<int> savedMasks = stackalloc int[NfaKeywordCount];
            var starts = new int[NfaKeywordCount][];
            var savedStarts = new int[NfaKeywordCount][];
            for (var k = 0; k < NfaKeywordCount; k++)
            {
                starts[k] = new int[NfaTables.Lengths[k]];
                savedStarts[k] = new int[NfaTables.Lengths[k]];
            }

            var accepted = new List<(int KwIdx, int MatchStart)>(8);
            var acceptedAlt = new List<(int KwIdx, int MatchStart)>(8);

            var atBoundary = true;
            var pendingBareEsc = false;
            var pendingBareEscPos = -1;
            var failedRefuseOscUntil = -1;
            var failedRefuseStUntil = -1;
            var hdrPhase = 0;
            var hdrWord = new StringBuilder(24);
            var hdrOverflow = false;
            var hdrSawOpenQuote = false;
            var hdrChallengeTokenStart = -1;
            var st = new NfaTailState();

            void SaveNfaState(Span<int> srcMasks, Span<int> dstMasks)
            {
                srcMasks.CopyTo(dstMasks);
                for (var k = 0; k < NfaKeywordCount; k++)
                {
                    Array.Copy(starts[k], savedStarts[k], NfaTables.Lengths[k]);
                }
            }

            var i = 0;
            while (i < len)
            {
                var ch0 = raw[i];

                // 0) Bare-ESC + inner-CSI re-fusion: full CSI, bounded <=256 control string, nF, and 2-byte ESC
                var csiIntroLen = 0;
                var csiSeqStart = i;
                var csiParamStart = -1;

                if (pendingBareEsc)
                {
                    var barePos = pendingBareEscPos >= 0 ? pendingBareEscPos : i;
                    if (ch0 == '[' && raw.Slice(i).StartsWith(Redacted.AsSpan()))
                    {
                        pendingBareEsc = false;
                        pendingBareEscPos = -1;
                    }
                    else if (ch0 == '[')
                    {
                        pendingBareEsc = false;
                        pendingBareEscPos = -1;
                        csiIntroLen = 1;
                        csiSeqStart = barePos;
                        csiParamStart = i + 1;
                    }
                    else if (ch0 is ']' or 'P' or 'X' or '^' or '_')
                    {
                        var allowBel = ch0 == ']';
                        var matched = allowBel
                            ? TryFindReFusedControlStringEnd(raw, i + 1, allowBel: true, ref failedRefuseOscUntil, out var rfEnd, out _)
                            : TryFindReFusedControlStringEnd(raw, i + 1, allowBel: false, ref failedRefuseStUntil, out rfEnd, out _);
                        if (matched)
                        {
                            pendingBareEsc = false;
                            pendingBareEscPos = -1;
                            var introChar = ch0 is '_' or 'P' or 'X' ? ch0 : '\0';
                            FeedControlStringOptional(raw, barePos, i + 1, rfEnd, introChar, st, masks, starts, accepted, hdrChallengeTokenStart, rawSpans);
                            i = rfEnd;
                            continue;
                        }
                        pendingBareEsc = false;
                        pendingBareEscPos = -1;
                    }
                    else if (ch0 is >= '\x20' and <= '\x2F')
                    {
                        pendingBareEsc = false;
                        pendingBareEscPos = -1;
                        var interStart = i;
                        var j = i + 1;
                        while (j < len && (raw[j] is (>= '\x20' and <= '\x2F') || IsIgnorableEscInnerControl(raw[j]))) j++;
                        var interEnd = j;
                        var finalPos = -1;
                        char finalCh = '\0';
                        if (j < len && raw[j] is >= '\x30' and <= '\x7E')
                        {
                            finalPos = j;
                            finalCh = raw[j];
                            j++;
                        }

                        SaveNfaState(masks, savedMasks);
                        for (var p = interStart; p < interEnd; p++)
                        {
                            var pc = raw[p];
                            if (IsIgnorableEscInnerControl(pc)) continue;
                            NfaAdvanceTailByteFromEsc(st, barePos, p, pc, allowAuthEscStart: false);
                            NfaFeedByte(pc, barePos, allowSeed: true, allowAuthSeed: st.PrevAuthAccept, optional: true, masks, starts, accepted);
                            if (accepted.Count > 0)
                            {
                                NfaHandleAccepted(st, accepted, p + 1, raw, hdrChallengeTokenStart, rawSpans);
                            }
                        }

                        if (finalPos != -1)
                        {
                            NfaAdvanceTailByteFromEsc(st, barePos, finalPos, finalCh, allowAuthEscStart: true);
                            NfaFeedByte(finalCh, barePos, allowSeed: true, allowAuthSeed: st.PrevAuthAccept, optional: true, masks, starts, accepted);
                            NfaFeedByte(finalCh, barePos, allowSeed: true, allowAuthSeed: st.PrevAuthAccept, optional: true, savedMasks, savedStarts, acceptedAlt);
                            NfaMergeMasks(masks, starts, savedMasks, savedStarts);
                            if (acceptedAlt.Count > 0) accepted.AddRange(acceptedAlt);
                            if (accepted.Count > 0)
                            {
                                NfaHandleAccepted(st, accepted, j, raw, hdrChallengeTokenStart, rawSpans);
                            }
                        }

                        atBoundary = true;
                        i = j;
                        continue;
                    }
                    else if (ch0 is >= '\x30' and <= '\x7E')
                    {
                        pendingBareEsc = false;
                        pendingBareEscPos = -1;
                        NfaAdvanceTailByteFromEsc(st, barePos, i, ch0, allowAuthEscStart: true);
                        NfaFeedByte(ch0, barePos, allowSeed: true, allowAuthSeed: st.PrevAuthAccept, optional: true, masks, starts, accepted);
                        var j = i + 1;
                        if (accepted.Count > 0)
                        {
                            NfaHandleAccepted(st, accepted, j, raw, hdrChallengeTokenStart, rawSpans);
                        }
                        atBoundary = true;
                        i = j;
                        continue;
                    }
                    else if (ch0 != '\x1B')
                    {
                        pendingBareEsc = false;
                        pendingBareEscPos = -1;
                    }
                }

                // 1) CSI introducer: ESC [ (skipping VT500/ECMA-48 inner C0/DEL) or C1 CSI U+009B
                if (csiIntroLen == 0)
                {
                    if (ch0 == '\x1B')
                    {
                        var pEsc = i + 1;
                        while (pEsc < len && IsIgnorableEscInnerControl(raw[pEsc])) pEsc++;
                        if (pEsc < len && raw[pEsc] == '[')
                        {
                            csiIntroLen = (pEsc - i) + 1;
                            csiSeqStart = i;
                            csiParamStart = pEsc + 1;
                        }
                    }
                    else if (ch0 == '\x9B')
                    {
                        csiIntroLen = 1;
                        csiSeqStart = i;
                        csiParamStart = i + 1;
                    }
                }

                if (csiIntroLen > 0)
                {
                    var seqStart = csiSeqStart;
                    var paramStart = csiParamStart;
                    var j = paramStart;
                    while (j < len && (raw[j] is (>= '\x30' and <= '\x3F') || IsIgnorableEscInnerControl(raw[j]))) j++;
                    var paramEnd = j;
                    while (j < len && (raw[j] is (>= '\x20' and <= '\x2F') || IsIgnorableEscInnerControl(raw[j]))) j++;
                    var interEnd = j;
                    var finalPos = -1;
                    char finalCh = '\0';
                    if (j < len && raw[j] is >= '\x40' and <= '\x7E')
                    {
                        finalPos = j;
                        finalCh = raw[j];
                        j++;
                    }

                    // SGR (`\x1b[31m`, `\x1b[31\x7fm`, `\x1b[0m`, `\x1b[m`): skip transparently (keeping pendingBareEsc intact);
                    // for parameterless `\x1b[m`, optionally feed `'m'` into keyword NFA (`h\x1b[mac-sha256 ...`)
                    if (IsSgrCsi(raw, paramStart, paramEnd, interEnd, finalPos, finalCh))
                    {
                        if (HasNoNonIgnorableParams(raw, paramStart, paramEnd) && finalPos != -1)
                        {
                            NfaFeedByte('m', seqStart, allowSeed: false, allowAuthSeed: false, optional: true, masks, starts, accepted);
                            if (accepted.Count > 0)
                            {
                                NfaHandleAccepted(st, accepted, j, raw, hdrChallengeTokenStart, rawSpans);
                            }
                        }
                        i = j;
                        continue;
                    }

                    var isStdStrip = IsStandardStripCsi(raw, paramStart, paramEnd, interEnd, finalPos, finalCh);
                    SaveNfaState(masks, savedMasks);
                    var hasParamsOrInter = !HasNoNonIgnorableParams(raw, paramStart, interEnd);

                    if (hasParamsOrInter)
                    {
                        for (var p = paramStart; p < interEnd; p++)
                        {
                            var pc = raw[p];
                            if (IsIgnorableEscInnerControl(pc)) continue;
                            if (!isStdStrip)
                            {
                                NfaAdvanceTailByteFromEsc(st, seqStart, p, pc, allowAuthEscStart: false);
                            }
                            NfaFeedByte(pc, seqStart, allowSeed: true, allowAuthSeed: st.PrevAuthAccept, optional: true, masks, starts, accepted);
                            if (accepted.Count > 0)
                            {
                                NfaHandleAccepted(st, accepted, p + 1, raw, hdrChallengeTokenStart, rawSpans);
                            }
                        }

                        if (finalPos != -1)
                        {
                            if (!isStdStrip)
                            {
                                NfaAdvanceTailByteFromEsc(st, seqStart, finalPos, finalCh, allowAuthEscStart: true);
                            }
                            NfaFeedByte(finalCh, seqStart, allowSeed: true, allowAuthSeed: st.PrevAuthAccept, optional: true, masks, starts, accepted);
                            NfaFeedByte(finalCh, seqStart, allowSeed: true, allowAuthSeed: st.PrevAuthAccept, optional: true, savedMasks, savedStarts, acceptedAlt);
                            NfaMergeMasks(masks, starts, savedMasks, savedStarts);
                            if (acceptedAlt.Count > 0) accepted.AddRange(acceptedAlt);
                            if (accepted.Count > 0)
                            {
                                NfaHandleAccepted(st, accepted, j, raw, hdrChallengeTokenStart, rawSpans);
                            }
                        }
                    }
                    else if (finalPos != -1)
                    {
                        if (!isStdStrip)
                        {
                            NfaAdvanceTailByteFromEsc(st, seqStart, finalPos, finalCh, allowAuthEscStart: true);
                        }
                        NfaFeedByte(finalCh, seqStart, allowSeed: true, allowAuthSeed: st.PrevAuthAccept, optional: true, masks, starts, accepted);
                        if (accepted.Count > 0)
                        {
                            NfaHandleAccepted(st, accepted, j, raw, hdrChallengeTokenStart, rawSpans);
                        }
                    }

                    // Preserve pendingBareEsc across standard strip CSIs like \x1b[K so \x1b\x1b[K[256 re-fuses cleanly
                    if (!isStdStrip)
                    {
                        atBoundary = true;
                    }
                    i = j;
                    continue;
                }

                // 2) Remaining 7-bit ESC sequences (OSC, DCS/SOS/PM/APC, nF, 2-byte ESC, lone ESC)
                if (ch0 == '\x1B')
                {
                    var seqStart = i;
                    var pEsc = i + 1;
                    while (pEsc < len && IsIgnorableEscInnerControl(raw[pEsc])) pEsc++;
                    if (pEsc >= len)
                    {
                        pendingBareEsc = true;
                        i = len;
                        continue;
                    }

                    var next = raw[pEsc];
                    if (next == '\x1B')
                    {
                        pendingBareEsc = true;
                        pendingBareEscPos = seqStart;
                        i = pEsc;
                        continue;
                    }
                    if (next is '\x18' or '\x1A' or '\r' or '\n')
                    {
                        pendingBareEsc = false;
                        i = pEsc;
                        continue;
                    }

                    if (next == ']')
                    {
                        var endIdx = ScanStringEscapeEnd(raw, pEsc + 1, allowBel: true);
                        FeedControlStringOptional(raw, seqStart, pEsc + 1, endIdx, introChar: '\0', st, masks, starts, accepted, hdrChallengeTokenStart, rawSpans);
                        i = endIdx;
                        continue;
                    }

                    if (next is 'P' or 'X' or '^' or '_')
                    {
                        var endIdx = ScanStringEscapeEnd(raw, pEsc + 1, allowBel: false);
                        // Unwrap intro char for APC ('_') / DCS ('P') / SOS ('X') plus body bytes optionally in O(N)!
                        var introChar = next is '_' or 'P' or 'X' ? next : '\0';
                        FeedControlStringOptional(raw, seqStart, pEsc + 1, endIdx, introChar, st, masks, starts, accepted, hdrChallengeTokenStart, rawSpans);
                        i = endIdx;
                        continue;
                    }

                    if (next is >= '\x20' and <= '\x2F')
                    {
                        var interStart = pEsc;
                        var j = pEsc + 1;
                        while (j < len && (raw[j] is (>= '\x20' and <= '\x2F') || IsIgnorableEscInnerControl(raw[j]))) j++;
                        var interEnd = j;
                        var finalPos = -1;
                        char finalCh = '\0';
                        if (j < len && raw[j] is >= '\x30' and <= '\x7E')
                        {
                            finalPos = j;
                            finalCh = raw[j];
                            j++;
                        }

                        SaveNfaState(masks, savedMasks);
                        for (var p = interStart; p < interEnd; p++)
                        {
                            var pc = raw[p];
                            if (IsIgnorableEscInnerControl(pc)) continue;
                            NfaAdvanceTailByteFromEsc(st, seqStart, p, pc, allowAuthEscStart: false);
                            NfaFeedByte(pc, seqStart, allowSeed: true, allowAuthSeed: st.PrevAuthAccept, optional: true, masks, starts, accepted);
                            if (accepted.Count > 0)
                            {
                                NfaHandleAccepted(st, accepted, p + 1, raw, hdrChallengeTokenStart, rawSpans);
                            }
                        }

                        if (finalPos != -1)
                        {
                            NfaAdvanceTailByteFromEsc(st, seqStart, finalPos, finalCh, allowAuthEscStart: true);
                            NfaFeedByte(finalCh, seqStart, allowSeed: true, allowAuthSeed: st.PrevAuthAccept, optional: true, masks, starts, accepted);
                            NfaFeedByte(finalCh, seqStart, allowSeed: true, allowAuthSeed: st.PrevAuthAccept, optional: true, savedMasks, savedStarts, acceptedAlt);
                            NfaMergeMasks(masks, starts, savedMasks, savedStarts);
                            if (acceptedAlt.Count > 0) accepted.AddRange(acceptedAlt);
                            if (accepted.Count > 0)
                            {
                                NfaHandleAccepted(st, accepted, j, raw, hdrChallengeTokenStart, rawSpans);
                            }
                        }

                        atBoundary = true;
                        i = j;
                        continue;
                    }

                    if (next is >= '\x30' and <= '\x7E')
                    {
                        NfaAdvanceTailByteFromEsc(st, seqStart, pEsc, next, allowAuthEscStart: true);
                        NfaFeedByte(next, seqStart, allowSeed: true, allowAuthSeed: st.PrevAuthAccept, optional: true, masks, starts, accepted);
                        var j = pEsc + 1;
                        if (accepted.Count > 0)
                        {
                            NfaHandleAccepted(st, accepted, j, raw, hdrChallengeTokenStart, rawSpans);
                        }
                        atBoundary = true;
                        i = j;
                        continue;
                    }

                    // Lone ESC before another control (e.g. \x1b\x1b[0m[256 ...)
                    pendingBareEsc = true;
                    pendingBareEscPos = seqStart;
                    i = pEsc;
                    continue;
                }

                // 3) C1 control strings (U+0090, U+0098, U+009D, U+009E, U+009F) & other C1 controls
                if (ch0 is >= '\x80' and <= '\x9F')
                {
                    if (ch0 == '\x9D')
                    {
                        var endIdx = ScanStringEscapeEnd(raw, i + 1, allowBel: true);
                        FeedControlStringOptional(raw, i, i + 1, endIdx, introChar: '\0', st, masks, starts, accepted, hdrChallengeTokenStart, rawSpans);
                        i = endIdx;
                        continue;
                    }
                    if (ch0 is '\x90' or '\x98' or '\x9E' or '\x9F')
                    {
                        var endIdx = ScanStringEscapeEnd(raw, i + 1, allowBel: false);
                        FeedControlStringOptional(raw, i, i + 1, endIdx, introChar: '\0', st, masks, starts, accepted, hdrChallengeTokenStart, rawSpans);
                        i = endIdx;
                        continue;
                    }

                    pendingBareEsc = false;
                    hdrPhase = 0;
                    hdrWord.Clear();
                    hdrOverflow = false;
                    hdrSawOpenQuote = false;
                    hdrChallengeTokenStart = -1;
                    NfaFlushSecret(st, rawSpans);
                    if (st.AuthState is 3 or 4 or 5)
                    {
                        NfaFlushAuth(st, ' ', rawSpans);
                        st.AuthState = 0;
                    }
                    else if (st.AuthState == 1)
                    {
                        st.AuthState = 2;
                    }
                    NfaFlushV1(st, ' ', rawSpans);
                    masks.Clear();
                    atBoundary = true;
                    st.PrevAuthAccept = false;
                    i++;
                    continue;
                }

                // 4) Non-ASCII Unicode characters
                if (ch0 >= '\x80')
                {
                    pendingBareEsc = false;
                    hdrPhase = 0;
                    hdrWord.Clear();
                    hdrOverflow = false;
                    hdrSawOpenQuote = false;
                    hdrChallengeTokenStart = -1;
                    NfaFlushSecret(st, rawSpans);
                    if (st.AuthState is 3 or 4 or 5)
                    {
                        NfaFlushAuth(st, '\0', rawSpans);
                        st.AuthState = 0;
                    }
                    else if (st.AuthState is 1 or 2)
                    {
                        st.AuthState = 0;
                    }
                    NfaFlushV1(st, ch0, rawSpans);
                    masks.Clear();
                    atBoundary = true;
                    st.PrevAuthAccept = false;
                    i++;
                    continue;
                }

                // 5) Normal ASCII character (0x00..0x7F excluding 0x1B)
                pendingBareEsc = false;
                var ch = (ch0 < '\x20' || ch0 == '\x7F') ? ' ' : ch0;

                NfaUpdateHeaderState(
                    ref hdrPhase,
                    hdrWord,
                    ref hdrOverflow,
                    ref hdrSawOpenQuote,
                    ref hdrChallengeTokenStart,
                    i,
                    ch,
                    ch0);

                var nextPos = NfaAdvanceTailByte(st, raw, i, ch, rawSpans);
                var seedBoundary = atBoundary || IsSecretStartBoundary(raw, i);
                NfaFeedByte(ch, i, seedBoundary, st.PrevAuthAccept, optional: false, masks, starts, accepted);
                st.PrevAuthAccept = false;
                if (accepted.Count > 0)
                {
                    NfaHandleAccepted(st, accepted, nextPos, raw, hdrChallengeTokenStart, rawSpans);
                }

                atBoundary = !IsWordChar(ch);
                i = nextPos;
            }

            NfaFlushSecret(st, rawSpans);
            if (st.AuthState is 3 or 4 or 5)
            {
                NfaFlushAuth(st, '\0', rawSpans);
            }
            NfaFlushV1(st, '\0', rawSpans);
        }

        private static void FeedControlStringOptional(
            ReadOnlySpan<char> raw,
            int seqStart,
            int bodyStart,
            int endIdx,
            char introChar,
            NfaTailState st,
            Span<int> masks,
            int[][] starts,
            List<(int KwIdx, int MatchStart)> accepted,
            int hdrChallengeTokenStart,
            List<SpanRange> rawSpans)
        {
            // Compute content end excluding trailing ST (\x1b\ or \x9c) or BEL (\x07)
            var contentEnd = endIdx;
            if (contentEnd >= bodyStart + 2 && raw[contentEnd - 2] == '\x1B' && raw[contentEnd - 1] == '\\')
            {
                contentEnd -= 2;
            }
            else if (contentEnd >= bodyStart + 1 && raw[contentEnd - 1] is '\x07' or '\x9C')
            {
                contentEnd -= 1;
            }

            if (introChar != '\0')
            {
                NfaAdvanceTailByteFromEsc(st, seqStart, seqStart + 1, introChar, allowAuthEscStart: false);
                NfaFeedByte(introChar, seqStart, allowSeed: true, allowAuthSeed: st.PrevAuthAccept, optional: true, masks, starts, accepted);
                if (accepted.Count > 0)
                {
                    NfaHandleAccepted(st, accepted, seqStart + 2, raw, hdrChallengeTokenStart, rawSpans);
                }
            }

            for (var p = bodyStart; p < contentEnd; p++)
            {
                var pc = raw[p];
                if (pc is >= '\x20' and <= '\x7E')
                {
                    NfaAdvanceTailByteFromEsc(st, seqStart, p, pc, allowAuthEscStart: false);
                    NfaFeedByte(pc, seqStart, allowSeed: true, allowAuthSeed: st.PrevAuthAccept, optional: true, masks, starts, accepted);
                    if (accepted.Count > 0)
                    {
                        NfaHandleAccepted(st, accepted, p + 1, raw, hdrChallengeTokenStart, rawSpans);
                    }
                }
                else if ((pc < '\x20' && pc is not ('\r' or '\n')) || pc == '\x7F')
                {
                    NfaAdvanceTailByteFromEsc(st, seqStart, p, ' ', allowAuthEscStart: false);
                    NfaFeedByte(' ', seqStart, allowSeed: true, allowAuthSeed: st.PrevAuthAccept, optional: true, masks, starts, accepted);
                    if (accepted.Count > 0)
                    {
                        NfaHandleAccepted(st, accepted, p + 1, raw, hdrChallengeTokenStart, rawSpans);
                    }
                }
            }

            // If a secret matched inside the control string body, extend its end through the ST terminator so no dangling ST remains
            if (st.InSecret && st.SecretHasTail && st.SecretEnd <= endIdx && st.SecretEnd >= bodyStart)
            {
                st.SecretEnd = endIdx;
            }
        }

        // -------------------------------------------------------------------------
        // Explicit Secret Expansion & Span Merging / Application
        // -------------------------------------------------------------------------

        private static List<string> ExpandExplicitSecrets(IEnumerable<string?>? secrets)
        {
            if (secrets is null)
            {
                return new List<string>();
            }

            var variants = new HashSet<string>(StringComparer.Ordinal);
            var redactedUpper = Redacted.ToUpperInvariant();

            void AddCandidate(string? candidate)
            {
                if (string.IsNullOrEmpty(candidate) || candidate.Length < MinExplicitSecretLength)
                {
                    return;
                }

                if (redactedUpper.Contains(candidate.ToUpperInvariant(), StringComparison.Ordinal))
                {
                    return;
                }

                variants.Add(candidate);
            }

            void ExpandOne(string baseSecret)
            {
                if (baseSecret.Length < MinExplicitSecretLength
                    || redactedUpper.Contains(baseSecret.ToUpperInvariant(), StringComparison.Ordinal))
                {
                    return;
                }

                AddCandidate(baseSecret);
                if (baseSecret.Contains('/', StringComparison.Ordinal))
                {
                    AddCandidate(baseSecret.Replace("/", "\\/", StringComparison.Ordinal));
                }

                if (!ContainsLoneSurrogate(baseSecret))
                {
                    var encodedJson = JsonEncodedText.Encode(baseSecret).ToString();
                    AddCandidate(encodedJson);
                    if (encodedJson.Contains('/', StringComparison.Ordinal))
                    {
                        AddCandidate(encodedJson.Replace("/", "\\/", StringComparison.Ordinal));
                    }

                    var pct = PercentEncodeAllBytes(baseSecret);
                    AddCandidate(pct);
                    AddCandidate(ToAsciiLower(pct));
                    AddCandidate(PercentEncodeAllBytes(pct));

                    if (baseSecret.Length >= 8)
                    {
                        AddCandidate(Convert.ToBase64String(Encoding.UTF8.GetBytes(baseSecret)));
                    }
                }
            }

            foreach (var item in secrets)
            {
                if (string.IsNullOrEmpty(item))
                {
                    continue;
                }

                ExpandOne(item);
                var trimmed = item.Trim();
                if (!string.Equals(trimmed, item, StringComparison.Ordinal))
                {
                    ExpandOne(trimmed);
                }
            }

            var sorted = new List<string>(variants);
            sorted.Sort((a, b) => b.Length.CompareTo(a.Length));
            return sorted;
        }

        private static string PercentEncodeAllBytes(string value)
        {
            var bytes = Encoding.UTF8.GetBytes(value);
            var sb = new StringBuilder(bytes.Length * 3);
            for (var i = 0; i < bytes.Length; i++)
            {
                var b = bytes[i];
                if ((b >= 'A' && b <= 'Z')
                    || (b >= 'a' && b <= 'z')
                    || (b >= '0' && b <= '9')
                    || b is (byte)'-' or (byte)'.' or (byte)'_' or (byte)'~')
                {
                    sb.Append((char)b);
                }
                else
                {
                    sb.Append('%');
                    sb.Append(b.ToString("X2", CultureInfo.InvariantCulture));
                }
            }

            return sb.ToString();
        }

        private static List<SpanRange> MergeSpans(List<SpanRange> spans, int textLength)
        {
            var valid = new List<SpanRange>(spans.Count);
            for (var i = 0; i < spans.Count; i++)
            {
                var sp = spans[i];
                if (sp.Start >= 0 && sp.Start < sp.End && sp.End <= textLength)
                {
                    valid.Add(sp);
                }
            }

            if (valid.Count <= 1)
            {
                return valid;
            }

            valid.Sort((a, b) =>
            {
                var cmp = a.Start.CompareTo(b.Start);
                return cmp != 0 ? cmp : b.End.CompareTo(a.End);
            });

            var merged = new List<SpanRange>(valid.Count) { valid[0] };
            for (var i = 1; i < valid.Count; i++)
            {
                var current = valid[i];
                var last = merged[merged.Count - 1];
                if (current.Start <= last.End)
                {
                    if (current.End > last.End)
                    {
                        merged[merged.Count - 1] = new SpanRange(last.Start, current.End);
                    }
                }
                else
                {
                    merged.Add(current);
                }
            }

            return merged;
        }

        private static string ApplySpansToRaw(string text, List<SpanRange> spans)
        {
            var merged = MergeSpans(spans, text.Length);
            if (merged.Count == 0)
            {
                return text;
            }

            var sb = new StringBuilder(text.Length);
            var cursor = 0;
            for (var i = 0; i < merged.Count; i++)
            {
                var spanStart = merged[i].Start;
                var spanEnd = merged[i].End;

                // Absorb preceding bare ESC or aborted ESC[ to prevent `\x1B` + `[REDACTED]` -> `\x1B[R` CSI fusion!
                while (spanStart > cursor)
                {
                    if (text[spanStart - 1] == '\x1B')
                    {
                        spanStart--;
                    }
                    else if (spanStart - 2 >= cursor && text[spanStart - 2] == '\x1B' && text[spanStart - 1] == '[')
                    {
                        spanStart -= 2;
                    }
                    else
                    {
                        break;
                    }
                }

                if (spanStart > cursor)
                {
                    sb.Append(text, cursor, spanStart - cursor);
                }

                sb.Append(Redacted);
                cursor = spanEnd;
            }

            if (cursor < text.Length)
            {
                sb.Append(text, cursor, text.Length - cursor);
            }

            return sb.ToString();
        }
    }
}
