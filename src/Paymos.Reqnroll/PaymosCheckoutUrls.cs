using System;
using System.Collections.Generic;
using System.Globalization;
using System.Text;
using System.Text.RegularExpressions;

namespace Paymos.Reqnroll
{
    /// <summary>
    /// Strict Paymos Hosted Checkout URL allowlist (with optional <c>invoice_id</c> binding),
    /// locked API origin validator, multi-pass percent-decoding path validator, and RFC 3986 encoder.
    /// </summary>
    public static class PaymosCheckoutUrls
    {
        /// <summary>Maximum permitted URL or request path length in characters.</summary>
        public const int MaxUrlLength = 2048;

        private static readonly UTF8Encoding StrictUtf8 = new UTF8Encoding(
            encoderShouldEmitUTF8Identifier: false,
            throwOnInvalidBytes: true);

        private static readonly Regex CheckoutUrlRegex = new Regex(
            @"^https://(?:checkout\.paymos\.io/invoice|pay\.paymos\.io/i)/([A-Za-z0-9_-]{1,128})\z",
            RegexOptions.CultureInvariant | RegexOptions.Compiled);

        private static readonly Regex InvoiceIdRegex = new Regex(
            @"^[A-Za-z0-9_-]{1,128}\z",
            RegexOptions.CultureInvariant | RegexOptions.Compiled);

        private static readonly Regex PrefixedInvoiceIdRegex = new Regex(
            @"^inv_[A-Za-z0-9_-]{1,124}\z",
            RegexOptions.CultureInvariant | RegexOptions.Compiled);

        private static readonly Regex ProjectIdRegex = new Regex(
            @"^prj_[A-Za-z0-9_-]{1,124}\z",
            RegexOptions.CultureInvariant | RegexOptions.Compiled);

        private static readonly Regex WithdrawalIdRegex = new Regex(
            @"^wdr_[A-Za-z0-9_-]{1,124}\z",
            RegexOptions.CultureInvariant | RegexOptions.Compiled);

        private static readonly Regex PaymentChannelIdRegex = new Regex(
            @"^pc_[A-Za-z0-9_-]{1,125}\z",
            RegexOptions.CultureInvariant | RegexOptions.Compiled);

        private static readonly Regex PaymentChannelDepositIdRegex = new Regex(
            @"^pcd_[A-Za-z0-9_-]{1,124}\z",
            RegexOptions.CultureInvariant | RegexOptions.Compiled);

        private static readonly Regex PrintableAsciiPathRegex = new Regex(
            @"^/[\x21-\x7e]*\z",
            RegexOptions.CultureInvariant | RegexOptions.Compiled);

        private static readonly Regex BadPercentEscapeRegex = new Regex(
            @"%(?![0-9A-Fa-f]{2})",
            RegexOptions.CultureInvariant | RegexOptions.Compiled);

        private static readonly Regex EncodedForbiddenPathRegex = new Regex(
            @"%(?:2e|2f|5c|3b|00|0a|0d|3f|23|0[0-9a-f]|1[0-9a-f]|7f)",
            RegexOptions.IgnoreCase | RegexOptions.CultureInvariant | RegexOptions.Compiled);

        private static readonly Regex LoopbackHttpRegex = new Regex(
            @"^http://(127\.0\.0\.1|localhost|\[::1\]):([1-9][0-9]{0,4})/?\z",
            RegexOptions.CultureInvariant | RegexOptions.Compiled);

        private static readonly string[] EmbeddedCredentialMarkers =
        {
            "pk_",
            "rk_",
            "sk_",
            "rs_",
            "whsec_",
            "wgt_",
        };

        /// <summary>Returns <see langword="true"/> if <paramref name="text"/> contains a separator-anchored Paymos credential prefix.</summary>
        public static bool ContainsEmbeddedCredentialMarker(string? text)
        {
            if (string.IsNullOrEmpty(text))
            {
                return false;
            }

            if (PaymosRedactor.ContainsAnchoredSecretPrefix(text))
            {
                return true;
            }

            var lower = PaymosRedactor.ToAsciiLower(text);
            for (var i = 0; i < EmbeddedCredentialMarkers.Length; i++)
            {
                var marker = EmbeddedCredentialMarkers[i];
                var idx = 0;
                while ((idx = lower.IndexOf(marker, idx, StringComparison.Ordinal)) >= 0)
                {
                    if (idx == 0 || !PaymosRedactor.IsAsciiAlnum(lower[idx - 1]))
                    {
                        return true;
                    }
                    idx += marker.Length;
                }
            }

            return false;
        }

        /// <summary>
        /// Decodes percent-encoding up to <paramref name="maxPasses"/> rounds, returning all intermediate
        /// passes (starting with raw <paramref name="value"/>) and whether deeper nesting remains.
        /// Throws <see cref="PaymosConfigurationException"/> on malformed escapes or invalid UTF-8.
        /// </summary>
        public static (IReadOnlyList<string> Passes, bool Exceeded) InspectMultiPassPercent(
            string value,
            int maxPasses = PaymosRedactor.MaxDecodePasses)
        {
            if (value is null)
            {
                throw new PaymosConfigurationException("Value must not be null.");
            }

            if (PaymosRedactor.ContainsLoneSurrogate(value))
            {
                throw new PaymosConfigurationException("Value must be valid UTF-8 without lone surrogates.");
            }

            var passes = new List<string>(maxPasses + 1) { value };
            if (!value.Contains('%', StringComparison.Ordinal))
            {
                return (passes, false);
            }

            var current = value;
            for (var pass = 0; pass < maxPasses; pass++)
            {
                if (BadPercentEscapeRegex.IsMatch(current))
                {
                    throw new PaymosConfigurationException("Malformed percent-encoding sequence.");
                }

                var decoded = DecodePercentStrictUtf8(current);
                if (string.Equals(decoded, current, StringComparison.Ordinal))
                {
                    return (passes, false);
                }

                passes.Add(decoded);
                current = decoded;
            }

            if (current.Contains('%', StringComparison.Ordinal))
            {
                if (BadPercentEscapeRegex.IsMatch(current))
                {
                    throw new PaymosConfigurationException("Malformed percent-encoding sequence.");
                }

                var probe = DecodePercentStrictUtf8(current);
                if (!string.Equals(probe, current, StringComparison.Ordinal))
                {
                    return (passes, true);
                }
            }

            return (passes, false);
        }

        /// <summary>RFC 3986 percent-encodes <paramref name="value"/> (leaving only unreserved <c>-._~</c> unescaped).</summary>
        public static string Rfc3986Encode(string value)
        {
            if (value is null)
            {
                throw new PaymosConfigurationException("URI component must not be null.");
            }

            if (PaymosRedactor.ContainsLoneSurrogate(value))
            {
                throw new PaymosConfigurationException("URI component must be valid UTF-8 without lone surrogates.");
            }

            var bytes = StrictUtf8.GetBytes(value);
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

        /// <summary>Validates and RFC 3986-encodes a single non-empty API path segment.</summary>
        public static string EncodePathSegment(string? segment, string fieldName = "id")
        {
            if (string.IsNullOrWhiteSpace(segment))
            {
                throw new PaymosConfigurationException($"Parameter '{fieldName}' must be a non-empty string.");
            }

            var clean = segment.Trim();
            if (clean is "." or ".."
                || clean.Contains('/', StringComparison.Ordinal)
                || clean.Contains('\\', StringComparison.Ordinal)
                || clean.Contains('?', StringComparison.Ordinal)
                || clean.Contains('#', StringComparison.Ordinal)
                || clean.Contains(';', StringComparison.Ordinal)
                || clean.Contains('%', StringComparison.Ordinal)
                || PaymosRedactor.ContainsControlChar(clean)
                || PaymosRedactor.ContainsLoneSurrogate(clean))
            {
                throw new PaymosConfigurationException($"Parameter '{fieldName}' contains disallowed path characters.");
            }

            if (ContainsEmbeddedCredentialMarker(clean))
            {
                throw new PaymosConfigurationException($"Parameter '{fieldName}' must not contain Paymos credentials.");
            }

            return Rfc3986Encode(clean);
        }

        /// <summary>Validates a Paymos invoice ID (<c>[A-Za-z0-9_-]{1,128}</c>) with no embedded credentials.</summary>
        public static string ValidateInvoiceId(string? invoiceId)
        {
            if (string.IsNullOrEmpty(invoiceId)
                || PaymosRedactor.ContainsLoneSurrogate(invoiceId)
                || !InvoiceIdRegex.IsMatch(invoiceId))
            {
                throw new PaymosConfigurationException(
                    "invoice_id must be 1 to 128 ASCII letters, digits, underscores, or hyphens.");
            }

            if (ContainsEmbeddedCredentialMarker(invoiceId)
                || !string.Equals(PaymosRedactor.RedactSecrets(invoiceId), invoiceId, StringComparison.Ordinal))
            {
                throw new PaymosConfigurationException(
                    "invoice_id must never contain Paymos API or webhook keys.");
            }

            return invoiceId;
        }

        /// <summary>Validates an <c>inv_*</c> prefixed Paymos invoice identifier.</summary>
        public static string ValidatePrefixedInvoiceId(string? invoiceId)
        {
            var clean = ValidateInvoiceId(invoiceId);
            if (!PrefixedInvoiceIdRegex.IsMatch(clean))
            {
                throw new PaymosConfigurationException(
                    "invoice_id must start with 'inv_' followed by 1..124 identifier characters.");
            }

            return clean;
        }

        /// <summary>Validates a <c>prj_*</c> prefixed Paymos project identifier.</summary>
        public static string ValidateProjectId(string? projectId)
        {
            if (string.IsNullOrEmpty(projectId)
                || PaymosRedactor.ContainsLoneSurrogate(projectId)
                || !ProjectIdRegex.IsMatch(projectId))
            {
                throw new PaymosConfigurationException(
                    "project_id must start with 'prj_' followed by 1..124 ASCII letters, digits, underscores, or hyphens.");
            }

            if (ContainsEmbeddedCredentialMarker(projectId))
            {
                throw new PaymosConfigurationException("project_id must not contain Paymos credential prefixes.");
            }

            return projectId;
        }

        /// <summary>Validates a <c>wdr_*</c> prefixed Paymos withdrawal or refund identifier.</summary>
        public static string ValidateWithdrawalId(string? withdrawalId)
        {
            if (string.IsNullOrEmpty(withdrawalId)
                || PaymosRedactor.ContainsLoneSurrogate(withdrawalId)
                || !WithdrawalIdRegex.IsMatch(withdrawalId)
                || ContainsEmbeddedCredentialMarker(withdrawalId))
            {
                throw new PaymosConfigurationException(
                    "withdrawal_id must start with 'wdr_' followed by 1..124 identifier characters.");
            }

            return withdrawalId;
        }

        /// <summary>Validates a <c>pc_*</c> prefixed Paymos Payment Channel identifier.</summary>
        public static string ValidatePaymentChannelId(string? channelId)
        {
            if (string.IsNullOrEmpty(channelId)
                || PaymosRedactor.ContainsLoneSurrogate(channelId)
                || !PaymentChannelIdRegex.IsMatch(channelId)
                || ContainsEmbeddedCredentialMarker(channelId))
            {
                throw new PaymosConfigurationException(
                    "payment_channel_id must start with 'pc_' followed by 1..125 identifier characters.");
            }

            return channelId;
        }

        /// <summary>Validates a <c>pcd_*</c> prefixed Paymos Payment Channel deposit identifier.</summary>
        public static string ValidatePaymentChannelDepositId(string? depositId)
        {
            if (string.IsNullOrEmpty(depositId)
                || PaymosRedactor.ContainsLoneSurrogate(depositId)
                || !PaymentChannelDepositIdRegex.IsMatch(depositId)
                || ContainsEmbeddedCredentialMarker(depositId))
            {
                throw new PaymosConfigurationException(
                    "payment_channel_deposit_id must start with 'pcd_' followed by 1..124 identifier characters.");
            }

            return depositId;
        }

        /// <summary>Constructs an allowlisted Paymos Hosted Checkout URL from a validated <paramref name="invoiceId"/>.</summary>
        public static string BuildHostedCheckoutUrl(string invoiceId, bool useShortDomain = false)
        {
            var cleanId = ValidateInvoiceId(invoiceId);
            var prefix = useShortDomain ? PaymosCatalog.PayInvoicePrefix : PaymosCatalog.CheckoutInvoicePrefix;
            return prefix + cleanId;
        }

        /// <summary>
        /// Strictly validates a Paymos Hosted Checkout URL against the exact allowlist
        /// <c>https://checkout.paymos.io/invoice/{id}</c> and <c>https://pay.paymos.io/i/{id}</c>,
        /// and optionally binds the extracted invoice identifier to <paramref name="expectedInvoiceId"/>.
        /// </summary>
        public static string ValidateHostedCheckoutUrl(string? url, string? expectedInvoiceId = null)
        {
            if (string.IsNullOrEmpty(url)
                || url.Length > MaxUrlLength
                || PaymosRedactor.ContainsLoneSurrogate(url)
                || !PaymosRedactor.IsAscii(url)
                || PaymosRedactor.ContainsControlChar(url))
            {
                throw new PaymosConfigurationException(
                    "Checkout payment_url must strictly match https://checkout.paymos.io/invoice/{id} or https://pay.paymos.io/i/{id}.");
            }

            var match = CheckoutUrlRegex.Match(url);
            if (!match.Success)
            {
                throw new PaymosConfigurationException(
                    "Checkout payment_url must strictly match https://checkout.paymos.io/invoice/{id} or https://pay.paymos.io/i/{id} with lowercase scheme/host and no userinfo, port, trailing dot, query, fragment, percent-encoding, or traversal.");
            }

            var invoiceId = match.Groups[1].Value;
            ValidateInvoiceId(invoiceId);

            if (expectedInvoiceId is not null)
            {
                var cleanExpected = ValidateInvoiceId(expectedInvoiceId);
                if (!string.Equals(invoiceId, cleanExpected, StringComparison.Ordinal))
                {
                    throw new PaymosConfigurationException(
                        "Checkout payment_url invoice identifier does not match expected invoice_id.");
                }
            }

            if (!Uri.TryCreate(url, UriKind.Absolute, out var uri)
                || !string.Equals(uri.Scheme, Uri.UriSchemeHttps, StringComparison.Ordinal)
                || (!string.Equals(uri.Host, "checkout.paymos.io", StringComparison.Ordinal)
                    && !string.Equals(uri.Host, "pay.paymos.io", StringComparison.Ordinal))
                || !uri.IsDefaultPort
                || !string.IsNullOrEmpty(uri.UserInfo)
                || !string.IsNullOrEmpty(uri.Query)
                || !string.IsNullOrEmpty(uri.Fragment))
            {
                throw new PaymosConfigurationException(
                    "Checkout payment_url failed structural Hosted Checkout allowlist validation.");
            }

            return url;
        }

        /// <summary>Returns <see langword="true"/> iff <paramref name="url"/> passes strict Hosted Checkout allowlist validation (and optional <paramref name="expectedInvoiceId"/> binding).</summary>
        public static bool IsValidHostedCheckoutUrl(string? url, string? expectedInvoiceId = null)
        {
            try
            {
                ValidateHostedCheckoutUrl(url, expectedInvoiceId);
                return true;
            }
            catch (PaymosConfigurationException)
            {
                return false;
            }
        }

        /// <summary>
        /// Validates and normalizes the Paymos Merchant API origin.
        /// Production and Sandbox traffic are strictly locked to <c>https://api.paymos.io</c>.
        /// Loopback plain HTTP is permitted only when <paramref name="allowLoopbackHttp"/> is <see langword="true"/>.
        /// </summary>
        public static string ValidateApiBaseUrl(
            string? baseUrl = PaymosCatalog.ApiBaseUrl,
            bool allowLoopbackHttp = false)
        {
            if (string.IsNullOrEmpty(baseUrl)
                || baseUrl.Length > MaxUrlLength
                || PaymosRedactor.ContainsLoneSurrogate(baseUrl)
                || !PaymosRedactor.IsAscii(baseUrl)
                || !string.Equals(baseUrl, baseUrl.Trim(), StringComparison.Ordinal)
                || PaymosRedactor.ContainsControlChar(baseUrl))
            {
                throw new PaymosConfigurationException("baseUrl must be https://api.paymos.io.");
            }

            if (baseUrl.Contains('?', StringComparison.Ordinal)
                || baseUrl.Contains('#', StringComparison.Ordinal)
                || baseUrl.Contains('\\', StringComparison.Ordinal)
                || baseUrl.Contains('@', StringComparison.Ordinal)
                || baseUrl.Contains('%', StringComparison.Ordinal))
            {
                throw new PaymosConfigurationException(
                    "baseUrl must not contain userinfo, query, fragment, backslashes, or percent-encoding.");
            }

            if (string.Equals(baseUrl, PaymosCatalog.ApiBaseUrl, StringComparison.Ordinal)
                || string.Equals(baseUrl, PaymosCatalog.ApiBaseUrl + "/", StringComparison.Ordinal))
            {
                return PaymosCatalog.ApiBaseUrl;
            }

            if (allowLoopbackHttp)
            {
                var match = LoopbackHttpRegex.Match(baseUrl);
                if (match.Success
                    && int.TryParse(match.Groups[2].Value, NumberStyles.None, CultureInfo.InvariantCulture, out var port)
                    && port is >= 1 and <= 65535)
                {
                    var host = match.Groups[1].Value;
                    return $"http://{host}:{port}";
                }
            }

            throw new PaymosConfigurationException(
                "Untrusted API baseUrl rejected: Paymos Merchant API requests are strictly locked to https://api.paymos.io.");
        }

        /// <summary>
        /// Strictly validates a Paymos API request path against traversal, matrix parameters (<c>;</c>),
        /// delimiter smuggling, and multi-pass percent-encoding evasion (up to 6 passes).
        /// </summary>
        public static string ValidateApiPath(string? path)
        {
            if (string.IsNullOrEmpty(path)
                || path.Length > MaxUrlLength
                || PaymosRedactor.ContainsLoneSurrogate(path)
                || !PrintableAsciiPathRegex.IsMatch(path)
                || path.Contains("//", StringComparison.Ordinal)
                || path.Contains('?', StringComparison.Ordinal)
                || path.Contains('#', StringComparison.Ordinal)
                || path.Contains('\\', StringComparison.Ordinal)
                || path.Contains(';', StringComparison.Ordinal)
                || BadPercentEscapeRegex.IsMatch(path)
                || EncodedForbiddenPathRegex.IsMatch(path))
            {
                throw new PaymosConfigurationException(
                    "Request path must start with '/' and contain printable ASCII without duplicate slashes, dot traversal, matrix parameters (';'), backslashes, '?', '#', whitespace, or encoded controls.");
            }

            foreach (var segment in path.Split('/'))
            {
                if (segment is "." or "..")
                {
                    throw new PaymosConfigurationException("Request path must not contain dot traversal segments.");
                }

                var (segPasses, segExceeded) = InspectMultiPassPercent(segment);
                if (segExceeded)
                {
                    throw new PaymosConfigurationException("Request path contains excessive nested percent-encoding (>6 passes).");
                }

                for (var i = 0; i < segPasses.Count; i++)
                {
                    var decoded = segPasses[i];
                    if (decoded is "." or ".."
                        || decoded.Contains('/', StringComparison.Ordinal)
                        || decoded.Contains('\\', StringComparison.Ordinal)
                        || decoded.Contains('?', StringComparison.Ordinal)
                        || decoded.Contains('#', StringComparison.Ordinal)
                        || decoded.Contains(';', StringComparison.Ordinal)
                        || PaymosRedactor.ContainsControlChar(decoded))
                    {
                        throw new PaymosConfigurationException("Request path contains disallowed percent-encoded characters.");
                    }
                }
            }

            var (fullPasses, fullExceeded) = InspectMultiPassPercent(path);
            if (fullExceeded)
            {
                throw new PaymosConfigurationException("Request path contains excessive nested percent-encoding (>6 passes).");
            }

            for (var i = 0; i < fullPasses.Count; i++)
            {
                var decodedPath = fullPasses[i];
                if (decodedPath.Contains("//", StringComparison.Ordinal)
                    || decodedPath.Contains('\\', StringComparison.Ordinal)
                    || decodedPath.Contains('?', StringComparison.Ordinal)
                    || decodedPath.Contains('#', StringComparison.Ordinal)
                    || decodedPath.Contains(';', StringComparison.Ordinal)
                    || PaymosRedactor.ContainsControlChar(decodedPath))
                {
                    throw new PaymosConfigurationException("Request path contains disallowed percent-encoded delimiters.");
                }

                foreach (var seg in decodedPath.Split('/'))
                {
                    if (seg is "." or "..")
                    {
                        throw new PaymosConfigurationException("Request path contains percent-encoded dot traversal.");
                    }
                }
            }

            return path;
        }

        internal static string DecodePercentStrictUtf8(string value)
        {
            var rawBytes = new List<byte>(value.Length);
            var i = 0;
            while (i < value.Length)
            {
                if (value[i] == '%')
                {
                    if (i + 2 >= value.Length
                        || !PaymosRedactor.IsHexChar(value[i + 1])
                        || !PaymosRedactor.IsHexChar(value[i + 2]))
                    {
                        throw new PaymosConfigurationException("Malformed percent-encoding sequence.");
                    }

                    var b = (PaymosRedactor.HexValue(value[i + 1]) << 4) | PaymosRedactor.HexValue(value[i + 2]);
                    rawBytes.Add((byte)b);
                    i += 3;
                }
                else
                {
                    var ch = value[i];
                    if (ch < 0x80)
                    {
                        rawBytes.Add((byte)ch);
                        i++;
                    }
                    else if (char.IsHighSurrogate(ch))
                    {
                        if (i + 1 >= value.Length || !char.IsLowSurrogate(value[i + 1]))
                        {
                            throw new PaymosConfigurationException("Value contains lone UTF-16 surrogate.");
                        }

                        var pairBytes = StrictUtf8.GetBytes(value.Substring(i, 2));
                        rawBytes.AddRange(pairBytes);
                        i += 2;
                    }
                    else if (char.IsLowSurrogate(ch))
                    {
                        throw new PaymosConfigurationException("Value contains lone UTF-16 surrogate.");
                    }
                    else
                    {
                        var charBytes = StrictUtf8.GetBytes(new[] { ch });
                        rawBytes.AddRange(charBytes);
                        i++;
                    }
                }
            }

            try
            {
                return StrictUtf8.GetString(rawBytes.ToArray());
            }
            catch (DecoderFallbackException ex)
            {
                throw new PaymosConfigurationException("Invalid UTF-8 sequence in percent-encoding.", ex);
            }
        }
    }
}
