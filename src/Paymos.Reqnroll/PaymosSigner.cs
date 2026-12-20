using System;
using System.Collections.Generic;
using System.Collections.ObjectModel;
using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;

namespace Paymos.Reqnroll
{
    /// <summary>
    /// Immutable canonical Paymos HMAC-SHA256 signed request metadata with redacted <see cref="ToString"/>.
    /// </summary>
    public sealed class PaymosSignedRequest
    {
        /// <summary>Canonical Unix timestamp seconds string sent in <c>X-Request-Timestamp</c>.</summary>
        public string Timestamp { get; }

        /// <summary>Normalized uppercase HTTP method.</summary>
        public string Method { get; }

        /// <summary>Validated request path.</summary>
        public string Path { get; }

        /// <summary>Canonical RFC 3986 encoded query string (with leading <c>?</c> when non-empty).</summary>
        public string Query { get; }

        /// <summary>Lowercase hex SHA-256 of the body bytes, or <c>""</c> when the body is empty.</summary>
        public string BodyHash { get; }

        /// <summary>Canonical 5-line string signed by HMAC-SHA256.</summary>
        public string StringToSign { get; }

        /// <summary>Base64-encoded HMAC-SHA256 signature.</summary>
        public string Signature { get; }

        /// <summary>Full <c>Authorization</c> header value (<c>HMAC-SHA256 {api_key}:{signature}</c>).</summary>
        public string Authorization { get; }

        /// <summary>Validated API key role and environment metadata.</summary>
        public PaymosKeyMetadata KeyMetadata { get; }

        /// <summary>Immutable dictionary containing <c>Authorization</c> and <c>X-Request-Timestamp</c>.</summary>
        public IReadOnlyDictionary<string, string> Headers { get; }

        internal PaymosSignedRequest(
            string timestamp,
            string method,
            string path,
            string query,
            string bodyHash,
            string stringToSign,
            string signature,
            string authorization,
            PaymosKeyMetadata keyMetadata)
        {
            Timestamp = timestamp;
            Method = method;
            Path = path;
            Query = query;
            BodyHash = bodyHash;
            StringToSign = stringToSign;
            Signature = signature;
            Authorization = authorization;
            KeyMetadata = keyMetadata;
            Headers = new ReadOnlyDictionary<string, string>(new Dictionary<string, string>(StringComparer.Ordinal)
            {
                [PaymosCatalog.AuthorizationHeader] = authorization,
                [PaymosCatalog.RequestTimestampHeader] = timestamp,
            });
        }

        /// <summary>Returns a secret-redacted diagnostic representation (never emits credentials or signatures).</summary>
        public override string ToString() =>
            $"PaymosSignedRequest(Timestamp={Timestamp}, Method={Method}, Path={Path}, BodyHash={BodyHash}, Key={KeyMetadata.MaskedKey}, Authorization={PaymosCatalog.AuthorizationSchemePrefix}{PaymosRedactor.Redacted})";
    }

    /// <summary>
    /// Canonical Paymos Merchant API v1 HMAC-SHA256 request signer, RFC 3986 query canonicalizer,
    /// and centralized multi-pass route-vs-role/environment validator.
    /// </summary>
    public static class PaymosSigner
    {
        private static readonly UTF8Encoding StrictUtf8 = new UTF8Encoding(
            encoderShouldEmitUTF8Identifier: false,
            throwOnInvalidBytes: true);

        private static readonly Regex AsciiMethodRegex = new Regex(
            @"^[A-Za-z]+\z",
            RegexOptions.CultureInvariant | RegexOptions.Compiled);

        private static readonly Regex CanonicalPositiveIntRegex = new Regex(
            @"^[1-9][0-9]{0,11}\z",
            RegexOptions.CultureInvariant | RegexOptions.Compiled);

        private static readonly Regex BadPercentEscapeRegex = new Regex(
            @"%(?![0-9A-Fa-f]{2})",
            RegexOptions.CultureInvariant | RegexOptions.Compiled);

        private static readonly Regex EncodedControlRegex = new Regex(
            @"%(?:0[0-9a-f]|1[0-9a-f]|7f)",
            RegexOptions.IgnoreCase | RegexOptions.CultureInvariant | RegexOptions.Compiled);

        /// <summary>
        /// Computes the canonical Paymos body hash: lowercase hex SHA-256 of exact UTF-8 body bytes,
        /// or <c>""</c> when <paramref name="body"/> is <see langword="null"/> or empty (never <c>sha256("")</c>).
        /// </summary>
        public static string ComputeBodyHash(string? body)
        {
            if (string.IsNullOrEmpty(body))
            {
                return string.Empty;
            }

            if (PaymosRedactor.ContainsLoneSurrogate(body))
            {
                throw new PaymosConfigurationException("Request body string must be valid UTF-8 without lone surrogates.");
            }

            return ComputeBodyHash(StrictUtf8.GetBytes(body));
        }

        /// <summary>
        /// Computes the canonical Paymos body hash: lowercase hex SHA-256 of exact body bytes,
        /// or <c>""</c> when <paramref name="bodyBytes"/> is empty (never <c>sha256("")</c>).
        /// </summary>
        public static string ComputeBodyHash(ReadOnlySpan<byte> bodyBytes)
        {
            if (bodyBytes.Length == 0)
            {
                return string.Empty;
            }

            Span<byte> hash = stackalloc byte[32];
            SHA256.HashData(bodyBytes, hash);
            return Convert.ToHexString(hash).ToLowerInvariant();
        }

        /// <summary>
        /// Canonicalizes a sequence of query <c>(key, value)</c> pairs using RFC 3986 encode-before-sort semantics.
        /// Returns <c>""</c> when empty, or <c>"?k1=v1&amp;k2=v2"</c> sorted by ordinal ASCII code units.
        /// </summary>
        public static string CanonicalizeQuery(IEnumerable<KeyValuePair<string, string>>? parameters)
        {
            if (parameters is null)
            {
                return string.Empty;
            }

            var encoded = new List<(string Key, string Value)>();
            foreach (var pair in parameters)
            {
                if (string.IsNullOrEmpty(pair.Key)
                    || PaymosRedactor.ContainsControlChar(pair.Key)
                    || PaymosRedactor.ContainsLoneSurrogate(pair.Key))
                {
                    throw new PaymosConfigurationException("Query parameter key must be a non-empty valid string without control characters.");
                }

                if (string.IsNullOrEmpty(pair.Value)
                    || PaymosRedactor.ContainsControlChar(pair.Value)
                    || PaymosRedactor.ContainsLoneSurrogate(pair.Value))
                {
                    throw new PaymosConfigurationException($"Query parameter value for '{pair.Key}' must be non-empty without control characters.");
                }

                RejectCredentialPrefixInValue(pair.Key, "Query parameter key");
                RejectCredentialPrefixInValue(pair.Value, "Query parameter value");

                encoded.Add((PaymosCheckoutUrls.Rfc3986Encode(pair.Key), PaymosCheckoutUrls.Rfc3986Encode(pair.Value)));
            }

            if (encoded.Count == 0)
            {
                return string.Empty;
            }

            encoded.Sort((a, b) =>
            {
                var cmp = string.CompareOrdinal(a.Key, b.Key);
                return cmp != 0 ? cmp : string.CompareOrdinal(a.Value, b.Value);
            });

            var sb = new StringBuilder();
            sb.Append('?');
            for (var i = 0; i < encoded.Count; i++)
            {
                if (i > 0)
                {
                    sb.Append('&');
                }

                sb.Append(encoded[i].Key).Append('=').Append(encoded[i].Value);
            }

            return sb.ToString();
        }

        /// <summary>
        /// Validates and canonicalizes a raw query string using RFC 3986 encode-before-sort semantics.
        /// Returns <c>""</c> for <see langword="null"/> or empty input, or <c>"?..."</c> sorted by ordinal ASCII code units.
        /// </summary>
        public static string CanonicalizeQuery(string? rawQuery)
        {
            if (string.IsNullOrEmpty(rawQuery))
            {
                return string.Empty;
            }

            if (string.Equals(rawQuery, "?", StringComparison.Ordinal))
            {
                throw new PaymosConfigurationException("Query string must not be a bare '?'.");
            }

            if (!PaymosRedactor.IsAscii(rawQuery)
                || PaymosRedactor.ContainsWhitespaceOrControl(rawQuery)
                || rawQuery.Contains('#', StringComparison.Ordinal))
            {
                throw new PaymosConfigurationException("Query string must be printable ASCII without '#', whitespace, or control characters.");
            }

            var body = rawQuery[0] == '?' ? rawQuery.Substring(1) : rawQuery;
            if (body.Length == 0 || body.Contains('?', StringComparison.Ordinal))
            {
                throw new PaymosConfigurationException("Query string must not contain multiple '?' characters.");
            }

            var pairs = new List<KeyValuePair<string, string>>();
            foreach (var segment in body.Split('&'))
            {
                var eqIdx = segment.IndexOf('=');
                if (segment.Length == 0 || eqIdx < 1 || eqIdx == segment.Length - 1)
                {
                    throw new PaymosConfigurationException("Each query parameter must be formatted as non-empty key=value.");
                }

                var rawKey = segment.Substring(0, eqIdx);
                var rawVal = segment.Substring(eqIdx + 1);
                if (rawVal.Contains('=', StringComparison.Ordinal))
                {
                    throw new PaymosConfigurationException("Query parameter values must RFC 3986 percent-encode '=' characters.");
                }

                if (BadPercentEscapeRegex.IsMatch(rawKey)
                    || BadPercentEscapeRegex.IsMatch(rawVal)
                    || EncodedControlRegex.IsMatch(rawKey)
                    || EncodedControlRegex.IsMatch(rawVal))
                {
                    throw new PaymosConfigurationException("Query string contains malformed or disallowed percent-encoding.");
                }

                var decKey = PaymosCheckoutUrls.DecodePercentStrictUtf8(rawKey);
                var decVal = PaymosCheckoutUrls.DecodePercentStrictUtf8(rawVal);
                if (decKey.Length == 0
                    || decVal.Length == 0
                    || PaymosRedactor.ContainsControlChar(decKey)
                    || PaymosRedactor.ContainsControlChar(decVal))
                {
                    throw new PaymosConfigurationException("Query parameters must decode to non-empty strings without control characters.");
                }

                RejectCredentialPrefixInValue(rawKey, "Query parameter key");
                RejectCredentialPrefixInValue(decKey, "Query parameter key");
                RejectCredentialPrefixInValue(rawVal, "Query parameter value");
                RejectCredentialPrefixInValue(decVal, "Query parameter value");

                pairs.Add(new KeyValuePair<string, string>(decKey, decVal));
            }

            return CanonicalizeQuery(pairs);
        }

        /// <summary>
        /// Returns <see langword="true"/> iff <paramref name="path"/> (raw or multi-pass percent-decoded lowercase)
        /// targets the unsigned <c>/v1/time</c> endpoint.
        /// </summary>
        public static bool IsUnsignedRoute(string path)
        {
            var cleanPath = PaymosCheckoutUrls.ValidateApiPath(path);
            var (passes, exceeded) = PaymosCheckoutUrls.InspectMultiPassPercent(cleanPath);
            if (exceeded)
            {
                throw new PaymosConfigurationException("API request path contains excessive nested percent-encoding (>6 passes).");
            }

            for (var i = 0; i < passes.Count; i++)
            {
                var normalized = NormalizeRouteCandidate(passes[i]);
                if (MatchesRoutePrefix(normalized, "/v1/time"))
                {
                    return true;
                }
            }

            return false;
        }

        /// <summary>
        /// Enforces Paymos route-vs-role and environment policy across BOTH the raw lowercase path
        /// and every multi-pass percent-decoded lowercase path (up to 6 passes, rejecting <c>;</c> matrix params).
        /// </summary>
        public static void ValidateKeyForRoute(PaymosKeyMetadata keyMetadata, string path)
        {
            ArgumentNullException.ThrowIfNull(keyMetadata);
            var cleanPath = PaymosCheckoutUrls.ValidateApiPath(path);
            var (passes, exceeded) = PaymosCheckoutUrls.InspectMultiPassPercent(cleanPath);
            if (exceeded)
            {
                throw new PaymosConfigurationException("API request path contains excessive nested percent-encoding (>6 passes).");
            }

            for (var i = 0; i < passes.Count; i++)
            {
                ValidateSingleRoutePass(keyMetadata, passes[i]);
            }
        }

        /// <summary>Builds the canonical 5-line string signed by HMAC-SHA256.</summary>
        public static string BuildStringToSign(
            long timestampSeconds,
            string method,
            string path,
            string? query = null,
            string? body = null) =>
            BuildStringToSign(NormalizeTimestamp(timestampSeconds), method, path, query, body);

        /// <summary>Builds the canonical 5-line string signed by HMAC-SHA256.</summary>
        public static string BuildStringToSign(
            string timestampSeconds,
            string method,
            string path,
            string? query = null,
            string? body = null)
        {
            var ts = NormalizeTimestamp(timestampSeconds);
            var upperMethod = NormalizeMethod(method);
            var cleanPath = PaymosCheckoutUrls.ValidateApiPath(path);
            var canonicalQuery = CanonicalizeQuery(query);
            var bodyHash = ComputeBodyHash(body);
            return $"{ts}\n{upperMethod}\n{cleanPath}\n{canonicalQuery}\n{bodyHash}";
        }

        /// <summary>
        /// Signs a Paymos Merchant API v1 request using canonical HMAC-SHA256 and enforces all
        /// credential, route-vs-role, environment, and secret-non-leakage invariants.
        /// </summary>
        public static PaymosSignedRequest SignRequest(
            string apiKey,
            string apiSecret,
            long timestampSeconds,
            string method,
            string path,
            string? query = null,
            string? body = null) =>
            SignRequest(
                apiKey,
                apiSecret,
                NormalizeTimestamp(timestampSeconds),
                method,
                path,
                query,
                string.IsNullOrEmpty(body) ? ReadOnlySpan<byte>.Empty : GetStrictBodyBytes(body));

        /// <summary>
        /// Signs a Paymos Merchant API v1 request using canonical HMAC-SHA256 and enforces all
        /// credential, route-vs-role, environment, and secret-non-leakage invariants.
        /// </summary>
        public static PaymosSignedRequest SignRequest(
            string apiKey,
            string apiSecret,
            string timestampSeconds,
            string method,
            string path,
            string? query = null,
            string? body = null) =>
            SignRequest(
                apiKey,
                apiSecret,
                timestampSeconds,
                method,
                path,
                query,
                string.IsNullOrEmpty(body) ? ReadOnlySpan<byte>.Empty : GetStrictBodyBytes(body));

        /// <summary>
        /// Signs a Paymos Merchant API v1 request with raw UTF-8 body bytes using canonical HMAC-SHA256.
        /// </summary>
        public static PaymosSignedRequest SignRequest(
            string apiKey,
            string apiSecret,
            string timestampSeconds,
            string method,
            string path,
            string? query,
            ReadOnlySpan<byte> bodyBytes)
        {
            var keyMetadata = PaymosRedactor.ValidateCredentialPair(apiKey, apiSecret);
            var ts = NormalizeTimestamp(timestampSeconds);
            var upperMethod = NormalizeMethod(method);
            var cleanPath = PaymosCheckoutUrls.ValidateApiPath(path);
            ValidateKeyForRoute(keyMetadata, cleanPath);

            var canonicalQuery = CanonicalizeQuery(query);
            RejectActiveSecretInComponent(cleanPath, apiSecret, "Request path");
            RejectActiveSecretInComponent(canonicalQuery, apiSecret, "Query string");

            var bodyHash = ComputeBodyHash(bodyBytes);
            var canonicalString = $"{ts}\n{upperMethod}\n{cleanPath}\n{canonicalQuery}\n{bodyHash}";

            var keyBytes = StrictUtf8.GetBytes(apiSecret);
            var payloadBytes = StrictUtf8.GetBytes(canonicalString);
            Span<byte> mac = stackalloc byte[32];
            HMACSHA256.HashData(keyBytes, payloadBytes, mac);

            var signature = Convert.ToBase64String(mac);
            var authorization = $"{PaymosCatalog.AuthorizationSchemePrefix}{apiKey}:{signature}";

            return new PaymosSignedRequest(
                timestamp: ts,
                method: upperMethod,
                path: cleanPath,
                query: canonicalQuery,
                bodyHash: bodyHash,
                stringToSign: canonicalString,
                signature: signature,
                authorization: authorization,
                keyMetadata: keyMetadata);
        }

        private static byte[] GetStrictBodyBytes(string body)
        {
            if (PaymosRedactor.ContainsLoneSurrogate(body))
            {
                throw new PaymosConfigurationException("Request body string must be valid UTF-8 without lone surrogates.");
            }

            return StrictUtf8.GetBytes(body);
        }

        private static string NormalizeMethod(string? method)
        {
            if (string.IsNullOrEmpty(method) || !AsciiMethodRegex.IsMatch(method))
            {
                throw new PaymosConfigurationException("HTTP method must be a non-empty ASCII alphabetic token.");
            }

            return method.ToUpperInvariant();
        }

        private static string NormalizeTimestamp(long timestampSeconds)
        {
            if (timestampSeconds <= 0 || timestampSeconds > PaymosCatalog.MaxUnixTimestamp)
            {
                throw new PaymosConfigurationException(
                    $"Request timestamp must be between 1 and {PaymosCatalog.MaxUnixTimestamp}.");
            }

            return timestampSeconds.ToString(CultureInfo.InvariantCulture);
        }

        private static string NormalizeTimestamp(string? timestampSeconds)
        {
            if (string.IsNullOrEmpty(timestampSeconds) || !CanonicalPositiveIntRegex.IsMatch(timestampSeconds))
            {
                throw new PaymosConfigurationException(
                    "Request timestamp must be a canonical positive Unix integer string without leading zeros.");
            }

            var parsed = long.Parse(timestampSeconds, NumberStyles.None, CultureInfo.InvariantCulture);
            if (parsed <= 0 || parsed > PaymosCatalog.MaxUnixTimestamp)
            {
                throw new PaymosConfigurationException(
                    $"Request timestamp must be between 1 and {PaymosCatalog.MaxUnixTimestamp}.");
            }

            return timestampSeconds;
        }

        private static bool MatchesRoutePrefix(string normalizedLowerPath, string prefix) =>
            string.Equals(normalizedLowerPath, prefix, StringComparison.Ordinal)
            || normalizedLowerPath.StartsWith(prefix + "/", StringComparison.Ordinal);

        private static string NormalizeRouteCandidate(string path)
        {
            var lowered = PaymosRedactor.ToAsciiLower(path);
            if (lowered.Length > 1 && lowered.EndsWith('/'))
            {
                lowered = lowered.Substring(0, lowered.Length - 1);
            }

            return lowered;
        }

        private static void ValidateSingleRoutePass(PaymosKeyMetadata keyMeta, string candidatePath)
        {
            var normalized = NormalizeRouteCandidate(candidatePath);

            if (normalized.Contains(';', StringComparison.Ordinal))
            {
                throw new PaymosConfigurationException("Matrix parameters (';') are forbidden in Paymos API paths.");
            }

            if (!MatchesRoutePrefix(normalized, "/v1"))
            {
                throw new PaymosConfigurationException("Signed Paymos API routes must target the /v1 namespace.");
            }

            if (MatchesRoutePrefix(normalized, "/v1/time"))
            {
                throw new PaymosConfigurationException(
                    "GET /v1/time is an unsigned anonymous endpoint and must not be signed with an API key.");
            }

            if (MatchesRoutePrefix(normalized, "/v1/sandbox"))
            {
                if (keyMeta.Environment != PaymosKeyEnvironment.Sandbox)
                {
                    throw new PaymosConfigurationException(
                        "Sandbox routes (/v1/sandbox/...) require a Sandbox (*_test_*) API key and secret.");
                }

                if (MatchesRoutePrefix(normalized, "/v1/sandbox/withdrawals"))
                {
                    if (keyMeta.Role != PaymosKeyRole.Payout)
                    {
                        throw new PaymosConfigurationException(
                            "Sandbox withdrawal routes require a Payout key (rk_test_*).");
                    }
                }
                else if (MatchesRoutePrefix(normalized, "/v1/sandbox/invoices")
                    || MatchesRoutePrefix(normalized, "/v1/sandbox/payment-channels")
                    || MatchesRoutePrefix(normalized, "/v1/sandbox/payment-channel-deposits")
                    || MatchesRoutePrefix(normalized, "/v1/sandbox/refunds"))
                {
                    if (keyMeta.Role != PaymosKeyRole.Payment)
                    {
                        throw new PaymosConfigurationException(
                            "Sandbox invoice, payment channel, and refund routes require a Payment key (pk_test_*).");
                    }
                }

                return;
            }

            if (MatchesRoutePrefix(normalized, "/v1/balances")
                || MatchesRoutePrefix(normalized, "/v1/withdrawals"))
            {
                if (keyMeta.Role != PaymosKeyRole.Payout)
                {
                    throw new PaymosConfigurationException(
                        "Balance and withdrawal routes require a Payout key (rk_live_* or rk_test_*).");
                }

                return;
            }

            if (MatchesRoutePrefix(normalized, "/v1/invoices")
                || MatchesRoutePrefix(normalized, "/v1/payment-channels")
                || MatchesRoutePrefix(normalized, "/v1/payment-channel-deposits")
                || MatchesRoutePrefix(normalized, "/v1/refunds"))
            {
                if (keyMeta.Role != PaymosKeyRole.Payment)
                {
                    throw new PaymosConfigurationException(
                        "Invoice, payment channel, and refund routes require a Payment key (pk_live_* or pk_test_*).");
                }
            }
        }

        private static void RejectCredentialPrefixInValue(string value, string label)
        {
            if (string.IsNullOrEmpty(value))
            {
                return;
            }

            var (passes, exceeded) = PaymosCheckoutUrls.InspectMultiPassPercent(value);
            if (exceeded)
            {
                throw new PaymosConfigurationException($"{label} contains excessive nested percent-encoding.");
            }

            for (var i = 0; i < passes.Count; i++)
            {
                var item = passes[i];
                if (PaymosRedactor.ContainsControlChar(item))
                {
                    throw new PaymosConfigurationException($"{label} must not contain control characters.");
                }

                if (PaymosRedactor.ContainsAnchoredSecretPrefix(item))
                {
                    throw new PaymosConfigurationException($"{label} must not contain Paymos credential prefixes.");
                }
            }
        }

        private static void RejectActiveSecretInComponent(string component, string apiSecret, string label)
        {
            if (string.IsNullOrEmpty(component) || string.IsNullOrEmpty(apiSecret))
            {
                return;
            }

            var encodedUpper = PaymosCheckoutUrls.Rfc3986Encode(apiSecret);
            var encodedLower = PaymosRedactor.ToAsciiLower(encodedUpper);
            if (component.Contains(apiSecret, StringComparison.Ordinal)
                || component.Contains(encodedUpper, StringComparison.Ordinal)
                || component.Contains(encodedLower, StringComparison.Ordinal))
            {
                throw new PaymosConfigurationException($"{label} must not contain the API signing secret.");
            }

            var (passes, exceeded) = PaymosCheckoutUrls.InspectMultiPassPercent(component);
            if (exceeded)
            {
                throw new PaymosConfigurationException($"{label} contains excessive nested percent-encoding.");
            }

            for (var i = 0; i < passes.Count; i++)
            {
                var item = passes[i];
                if (item.Contains(apiSecret, StringComparison.Ordinal)
                    || item.Contains(encodedUpper, StringComparison.Ordinal)
                    || item.Contains(encodedLower, StringComparison.Ordinal))
                {
                    throw new PaymosConfigurationException($"{label} must not contain an encoded API signing secret.");
                }
            }
        }
    }
}
