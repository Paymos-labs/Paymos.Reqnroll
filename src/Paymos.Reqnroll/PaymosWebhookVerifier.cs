using System;
using System.Collections.Generic;
using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;

namespace Paymos.Reqnroll
{
    /// <summary>Parsed Paymos <c>X-Webhook-Signature</c> header components.</summary>
    public sealed record PaymosParsedWebhookHeader(
        long Timestamp,
        string TimestampString,
        IReadOnlyList<string> Signatures);

    /// <summary>Structured fail-closed result from <see cref="PaymosWebhookVerifier"/>.</summary>
    public sealed record PaymosWebhookVerificationResult(
        bool Valid,
        string? Reason = null,
        string Message = "",
        long? Timestamp = null,
        int? MatchedIndex = null,
        int? MatchedSecretIndex = null,
        int SignatureCount = 0,
        long? SkewSeconds = null);

    /// <summary>Result of extracting the canonical <c>X-Webhook-Signature</c> header from an HTTP header collection.</summary>
    public sealed record PaymosWebhookHeaderExtractionResult(
        bool Ok,
        string? Value = null,
        string? Reason = null,
        string Message = "");

    /// <summary>Validated Paymos webhook event envelope returned after signature and JSON verification.</summary>
    public sealed record PaymosWebhookEvent(
        string EventId,
        string EventType,
        int Version,
        long OccurredAt,
        JsonElement Data)
    {
        /// <summary>Extracts <c>data.is_test</c> if present and boolean; otherwise returns <see langword="null"/>.</summary>
        public bool? IsTest =>
            Data.ValueKind == JsonValueKind.Object
            && Data.TryGetProperty("is_test", out var prop)
            && prop.ValueKind is JsonValueKind.True or JsonValueKind.False
                ? prop.GetBoolean()
                : null;
    }

    /// <summary>
    /// Constant-time Paymos <c>X-Webhook-Signature</c> verifier, RFC 9110 header extractor,
    /// strict JSON envelope parser, and webhook signing helper.
    /// </summary>
    public static class PaymosWebhookVerifier
    {
        /// <summary>Maximum allowed <c>X-Webhook-Signature</c> header length in bytes.</summary>
        public const int MaxWebhookHeaderLength = 8192;

        /// <summary>Maximum number of <c>v1=</c> signatures permitted in one header.</summary>
        public const int MaxWebhookSignatures = 16;

        /// <summary>Maximum number of concurrent rotation secrets permitted.</summary>
        public const int MaxWebhookSecrets = 8;

        /// <summary>Maximum permitted JSON nesting depth in webhook payloads.</summary>
        public const int MaxWebhookJsonDepth = 32;

        private static readonly UTF8Encoding StrictUtf8 = new UTF8Encoding(
            encoderShouldEmitUTF8Identifier: false,
            throwOnInvalidBytes: true);

        private static readonly Regex Rfc9110FieldNameRegex = new Regex(
            @"^[!#$%&'*+\-.^_`|~0-9A-Za-z]{1,256}\z",
            RegexOptions.CultureInvariant | RegexOptions.Compiled);

        private static readonly Regex CanonicalPositiveIntRegex = new Regex(
            @"^[1-9][0-9]{0,11}\z",
            RegexOptions.CultureInvariant | RegexOptions.Compiled);

        private static readonly Regex LowerHex64Regex = new Regex(
            @"^[0-9a-f]{64}\z",
            RegexOptions.CultureInvariant | RegexOptions.Compiled);

        private static readonly Regex DuplicateTRegex = new Regex(
            @"(?:^|,\s*)t=",
            RegexOptions.CultureInvariant | RegexOptions.Compiled);

        // Non-canonical legacy webhook alias names are explicitly rejected fail-closed.
        private static readonly HashSet<string> ForbiddenLegacyHeaders = new HashSet<string>(StringComparer.Ordinal)
        {
            string.Join("-", "x", "paymos", "signature"),
            string.Join("-", "x", "paymos", "webhook"),
        };

        /// <summary>Returns <see langword="true"/> iff <paramref name="headerName"/> conforms to RFC 9110 §5.6.2 token syntax.</summary>
        public static bool IsValidHttpHeaderName(string? headerName) =>
            !string.IsNullOrEmpty(headerName) && Rfc9110FieldNameRegex.IsMatch(headerName);

        /// <summary>
        /// Strictly extracts ONLY the canonical <c>X-Webhook-Signature</c> header from HTTP header pairs.
        /// Rejects RFC 9110 invalid header names, non-canonical aliases, and duplicate <c>X-Webhook-Signature</c> headers.
        /// </summary>
        public static PaymosWebhookHeaderExtractionResult ExtractSignatureHeader(
            IEnumerable<KeyValuePair<string, string>>? headers)
        {
            if (headers is null)
            {
                return new PaymosWebhookHeaderExtractionResult(
                    Ok: false,
                    Reason: "missing_signature",
                    Message: $"Missing {PaymosCatalog.WebhookSignatureHeader} header.");
            }

            var targetLower = PaymosRedactor.ToAsciiLower(PaymosCatalog.WebhookSignatureHeader);
            string? foundValue = null;
            var matchCount = 0;

            foreach (var entry in headers)
            {
                if (!IsValidHttpHeaderName(entry.Key))
                {
                    return new PaymosWebhookHeaderExtractionResult(
                        Ok: false,
                        Reason: "invalid_header_name",
                        Message: "Header name violates RFC 9110 token syntax.");
                }

                var keyLower = PaymosRedactor.ToAsciiLower(entry.Key);
                if (ForbiddenLegacyHeaders.Contains(keyLower))
                {
                    return new PaymosWebhookHeaderExtractionResult(
                        Ok: false,
                        Reason: "forbidden_legacy_header",
                        Message: $"Non-canonical webhook signature header is forbidden; send ONLY {PaymosCatalog.WebhookSignatureHeader}.");
                }

                if (string.Equals(keyLower, targetLower, StringComparison.Ordinal))
                {
                    matchCount++;
                    if (matchCount > 1)
                    {
                        return new PaymosWebhookHeaderExtractionResult(
                            Ok: false,
                            Reason: "duplicate_header",
                            Message: $"Duplicate {PaymosCatalog.WebhookSignatureHeader} headers are forbidden.");
                    }

                    foundValue = entry.Value;
                }
            }

            if (string.IsNullOrWhiteSpace(foundValue))
            {
                return new PaymosWebhookHeaderExtractionResult(
                    Ok: false,
                    Reason: "missing_signature",
                    Message: $"Missing {PaymosCatalog.WebhookSignatureHeader} header.");
            }

            if (foundValue.Contains(", ", StringComparison.Ordinal) || DuplicateTRegex.Count(foundValue) > 1)
            {
                return new PaymosWebhookHeaderExtractionResult(
                    Ok: false,
                    Reason: "duplicate_header",
                    Message: $"Duplicate {PaymosCatalog.WebhookSignatureHeader} header values are forbidden.");
            }

            return new PaymosWebhookHeaderExtractionResult(Ok: true, Value: foundValue);
        }

        /// <summary>
        /// Strictly extracts ONLY the canonical <c>X-Webhook-Signature</c> header from multi-value HTTP headers.
        /// </summary>
        public static PaymosWebhookHeaderExtractionResult ExtractSignatureHeader(
            IEnumerable<KeyValuePair<string, IEnumerable<string>>>? headers)
        {
            if (headers is null)
            {
                return new PaymosWebhookHeaderExtractionResult(
                    Ok: false,
                    Reason: "missing_signature",
                    Message: $"Missing {PaymosCatalog.WebhookSignatureHeader} header.");
            }

            var targetLower = PaymosRedactor.ToAsciiLower(PaymosCatalog.WebhookSignatureHeader);
            var signatureKeyCount = 0;
            var flattened = new List<KeyValuePair<string, string>>();

            foreach (var entry in headers)
            {
                if (!IsValidHttpHeaderName(entry.Key))
                {
                    return new PaymosWebhookHeaderExtractionResult(
                        Ok: false,
                        Reason: "invalid_header_name",
                        Message: "Header name violates RFC 9110 token syntax.");
                }

                var keyLower = PaymosRedactor.ToAsciiLower(entry.Key);
                if (ForbiddenLegacyHeaders.Contains(keyLower))
                {
                    return new PaymosWebhookHeaderExtractionResult(
                        Ok: false,
                        Reason: "forbidden_legacy_header",
                        Message: $"Non-canonical webhook signature header is forbidden; send ONLY {PaymosCatalog.WebhookSignatureHeader}.");
                }

                if (string.Equals(keyLower, targetLower, StringComparison.Ordinal))
                {
                    signatureKeyCount++;
                    if (signatureKeyCount > 1)
                    {
                        return new PaymosWebhookHeaderExtractionResult(
                            Ok: false,
                            Reason: "duplicate_header",
                            Message: $"Duplicate {PaymosCatalog.WebhookSignatureHeader} headers are forbidden.");
                    }
                }

                if (entry.Value is null)
                {
                    continue;
                }

                foreach (var val in entry.Value)
                {
                    flattened.Add(new KeyValuePair<string, string>(entry.Key, val));
                }
            }

            return ExtractSignatureHeader(flattened);
        }

        /// <summary>
        /// Strictly parses <c>X-Webhook-Signature: t={unix},v1={64-lower-hex}[,v1=...]</c>.
        /// Returns <see langword="null"/> if malformed, oversized, containing whitespace/controls, or outside bounds.
        /// </summary>
        public static PaymosParsedWebhookHeader? ParseSignatureHeader(string? header)
        {
            if (string.IsNullOrEmpty(header)
                || header.Length > MaxWebhookHeaderLength
                || !PaymosRedactor.IsPrintableAsciiOnly(header))
            {
                return null;
            }

            long? timestamp = null;
            var timestampStr = string.Empty;
            var timestampCount = 0;
            var signatures = new List<string>();

            var parts = header.Split(',');
            for (var i = 0; i < parts.Length; i++)
            {
                var part = parts[i];
                if (part.Length == 0)
                {
                    return null;
                }

                var eqIdx = part.IndexOf('=');
                if (eqIdx <= 0 || eqIdx == part.Length - 1)
                {
                    return null;
                }

                var key = part.Substring(0, eqIdx);
                var value = part.Substring(eqIdx + 1);
                if (value.Contains('=', StringComparison.Ordinal))
                {
                    return null;
                }

                if (string.Equals(key, "t", StringComparison.Ordinal))
                {
                    timestampCount++;
                    if (timestampCount > 1 || !CanonicalPositiveIntRegex.IsMatch(value))
                    {
                        return null;
                    }

                    var parsedTs = long.Parse(value, NumberStyles.None, CultureInfo.InvariantCulture);
                    if (parsedTs <= 0 || parsedTs > PaymosCatalog.MaxUnixTimestamp)
                    {
                        return null;
                    }

                    timestamp = parsedTs;
                    timestampStr = value;
                }
                else if (string.Equals(key, "v1", StringComparison.Ordinal))
                {
                    if (!LowerHex64Regex.IsMatch(value) || signatures.Count >= MaxWebhookSignatures)
                    {
                        return null;
                    }

                    signatures.Add(value);
                }
                else
                {
                    return null;
                }
            }

            if (!timestamp.HasValue || timestampCount != 1 || signatures.Count == 0)
            {
                return null;
            }

            return new PaymosParsedWebhookHeader(
                timestamp.Value,
                timestampStr,
                Array.AsReadOnly(signatures.ToArray()));
        }

        /// <summary>Computes the lowercase 64-char hex HMAC-SHA256 webhook signature over <c>{t}.{rawBody}</c>.</summary>
        public static string SignPayload(string secret, long timestampSeconds, string rawBody)
        {
            if (rawBody is null || PaymosRedactor.ContainsLoneSurrogate(rawBody))
            {
                throw new PaymosConfigurationException("Webhook rawBody must be a valid UTF-8 string.");
            }

            return SignPayload(secret, timestampSeconds, StrictUtf8.GetBytes(rawBody));
        }

        /// <summary>Computes the lowercase 64-char hex HMAC-SHA256 webhook signature over <c>{t}.{rawBodyBytes}</c>.</summary>
        public static string SignPayload(string secret, long timestampSeconds, ReadOnlySpan<byte> rawBodyBytes)
        {
            var cleanSecret = PaymosRedactor.ValidateWebhookSecret(secret);
            if (timestampSeconds <= 0 || timestampSeconds > PaymosCatalog.MaxUnixTimestamp)
            {
                throw new PaymosConfigurationException(
                    $"Webhook timestamp must be between 1 and {PaymosCatalog.MaxUnixTimestamp}.");
            }

            var prefixBytes = Encoding.ASCII.GetBytes(timestampSeconds.ToString(CultureInfo.InvariantCulture) + ".");
            var payload = new byte[prefixBytes.Length + rawBodyBytes.Length];
            Buffer.BlockCopy(prefixBytes, 0, payload, 0, prefixBytes.Length);
            rawBodyBytes.CopyTo(payload.AsSpan(prefixBytes.Length));

            Span<byte> digest = stackalloc byte[32];
            HMACSHA256.HashData(StrictUtf8.GetBytes(cleanSecret), payload, digest);
            return Convert.ToHexString(digest).ToLowerInvariant();
        }

        /// <summary>Builds a canonical <c>X-Webhook-Signature</c> header with optional dual-<c>v1</c> rotation.</summary>
        public static string BuildSignatureHeader(
            string secret,
            long timestampSeconds,
            string rawBody,
            string? secondarySecret = null)
        {
            var primary = SignPayload(secret, timestampSeconds, rawBody);
            if (!string.IsNullOrEmpty(secondarySecret))
            {
                var secondary = SignPayload(secondarySecret, timestampSeconds, rawBody);
                return $"t={timestampSeconds.ToString(CultureInfo.InvariantCulture)},v1={primary},v1={secondary}";
            }

            return $"t={timestampSeconds.ToString(CultureInfo.InvariantCulture)},v1={primary}";
        }

        /// <summary>
        /// Verifies <c>X-Webhook-Signature</c> in constant time across ALL <c>(secret, v1)</c> pairs with zero early exit.
        /// </summary>
        public static PaymosWebhookVerificationResult VerifyDetailed(
            string rawBody,
            string? signatureHeader,
            string? secret,
            string? previousSecret = null,
            int toleranceSeconds = PaymosCatalog.DefaultWebhookToleranceSeconds,
            long? nowSeconds = null)
        {
            if (rawBody is null || PaymosRedactor.ContainsLoneSurrogate(rawBody))
            {
                return new PaymosWebhookVerificationResult(
                    Valid: false,
                    Reason: "invalid_body",
                    Message: "Webhook body must be valid UTF-8.");
            }

            return VerifyDetailed(
                StrictUtf8.GetBytes(rawBody),
                signatureHeader,
                secret is null ? null : new[] { secret },
                previousSecret,
                toleranceSeconds,
                nowSeconds);
        }

        /// <summary>
        /// Verifies <c>X-Webhook-Signature</c> from HTTP header pairs in constant time across ALL <c>(secret, v1)</c> pairs.
        /// </summary>
        public static PaymosWebhookVerificationResult VerifyFromHeaders(
            ReadOnlySpan<byte> rawBodyBytes,
            IEnumerable<KeyValuePair<string, string>>? headers,
            string? secret,
            string? previousSecret = null,
            int toleranceSeconds = PaymosCatalog.DefaultWebhookToleranceSeconds,
            long? nowSeconds = null)
        {
            var extracted = ExtractSignatureHeader(headers);
            if (!extracted.Ok)
            {
                return new PaymosWebhookVerificationResult(
                    Valid: false,
                    Reason: extracted.Reason,
                    Message: extracted.Message);
            }

            return VerifyDetailed(
                rawBodyBytes,
                extracted.Value,
                secret is null ? null : new[] { secret },
                previousSecret,
                toleranceSeconds,
                nowSeconds);
        }

        /// <summary>
        /// Verifies <c>X-Webhook-Signature</c> over exact raw bytes in constant time across ALL <c>(secret, v1)</c> pairs
        /// using non-short-circuiting <see cref="CryptographicOperations.FixedTimeEquals"/>.
        /// </summary>
        public static PaymosWebhookVerificationResult VerifyDetailed(
            ReadOnlySpan<byte> rawBodyBytes,
            string? signatureHeader,
            IEnumerable<string>? secrets,
            string? previousSecret = null,
            int toleranceSeconds = PaymosCatalog.DefaultWebhookToleranceSeconds,
            long? nowSeconds = null)
        {
            var secretBytesList = NormalizeWebhookSecrets(secrets, previousSecret, out var hasNonEmptyCandidate);
            if (secretBytesList is null)
            {
                if (hasNonEmptyCandidate)
                {
                    RunConstantWorkRejectPass(rawBodyBytes, signatureHeader);
                }

                return new PaymosWebhookVerificationResult(
                    Valid: false,
                    Reason: "invalid_secret",
                    Message: "At least one valid webhook signing secret is required.");
            }

            if (rawBodyBytes.Length > PaymosCatalog.DefaultMaxWebhookBodyBytes)
            {
                return new PaymosWebhookVerificationResult(
                    Valid: false,
                    Reason: "payload_too_large",
                    Message: $"Webhook body exceeds maximum allowed size of {PaymosCatalog.DefaultMaxWebhookBodyBytes} bytes.");
            }

            if (toleranceSeconds < PaymosCatalog.MinWebhookToleranceSeconds
                || toleranceSeconds > PaymosCatalog.MaxWebhookToleranceSeconds)
            {
                return new PaymosWebhookVerificationResult(
                    Valid: false,
                    Reason: "invalid_tolerance",
                    Message: $"Webhook tolerance must be between {PaymosCatalog.MinWebhookToleranceSeconds} and {PaymosCatalog.MaxWebhookToleranceSeconds} seconds.");
            }

            long current;
            if (nowSeconds.HasValue)
            {
                if (nowSeconds.Value <= 0 || nowSeconds.Value > PaymosCatalog.MaxUnixTimestamp)
                {
                    return new PaymosWebhookVerificationResult(
                        Valid: false,
                        Reason: "invalid_timestamp",
                        Message: "Reference Unix timestamp must be a positive integer.");
                }

                current = nowSeconds.Value;
            }
            else
            {
                current = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
            }

            if (string.IsNullOrEmpty(signatureHeader))
            {
                return new PaymosWebhookVerificationResult(
                    Valid: false,
                    Reason: "missing_signature",
                    Message: $"Missing {PaymosCatalog.WebhookSignatureHeader} header.");
            }

            var parsed = ParseSignatureHeader(signatureHeader);
            if (parsed is null)
            {
                return new PaymosWebhookVerificationResult(
                    Valid: false,
                    Reason: "malformed_header",
                    Message: $"Malformed {PaymosCatalog.WebhookSignatureHeader} header.");
            }

            var skew = Math.Abs(current - parsed.Timestamp);
            if (skew > toleranceSeconds)
            {
                return new PaymosWebhookVerificationResult(
                    Valid: false,
                    Reason: "timestamp_skew",
                    Message: "Webhook timestamp is outside the allowed replay tolerance window.",
                    Timestamp: parsed.Timestamp,
                    SignatureCount: parsed.Signatures.Count,
                    SkewSeconds: skew);
            }

            var tsPrefix = Encoding.ASCII.GetBytes(parsed.TimestampString + ".");
            var signedPayload = new byte[tsPrefix.Length + rawBodyBytes.Length];
            Buffer.BlockCopy(tsPrefix, 0, signedPayload, 0, tsPrefix.Length);
            rawBodyBytes.CopyTo(signedPayload.AsSpan(tsPrefix.Length));

            var expectedDigests = new byte[secretBytesList.Count][];
            for (var s = 0; s < secretBytesList.Count; s++)
            {
                expectedDigests[s] = HMACSHA256.HashData(secretBytesList[s], signedPayload);
            }

            var candidateDigests = new byte[parsed.Signatures.Count][];
            for (var k = 0; k < parsed.Signatures.Count; k++)
            {
                candidateDigests[k] = Convert.FromHexString(parsed.Signatures[k]);
            }

            // Non-short-circuiting constant-time comparison across ALL (secret, v1) pairs.
            var matched = 0;
            int? matchedIndex = null;
            int? matchedSecretIndex = null;

            for (var secretIdx = 0; secretIdx < expectedDigests.Length; secretIdx++)
            {
                var expected = expectedDigests[secretIdx];
                for (var sigIdx = 0; sigIdx < candidateDigests.Length; sigIdx++)
                {
                    if (CryptographicOperations.FixedTimeEquals(candidateDigests[sigIdx], expected))
                    {
                        matched |= 1;
                        if (!matchedIndex.HasValue)
                        {
                            matchedIndex = sigIdx;
                            matchedSecretIndex = secretIdx;
                        }
                    }
                }
            }

            if (matched == 1 && matchedIndex.HasValue)
            {
                return new PaymosWebhookVerificationResult(
                    Valid: true,
                    Timestamp: parsed.Timestamp,
                    MatchedIndex: matchedIndex,
                    MatchedSecretIndex: matchedSecretIndex,
                    SignatureCount: parsed.Signatures.Count,
                    SkewSeconds: skew);
            }

            return new PaymosWebhookVerificationResult(
                Valid: false,
                Reason: "signature_mismatch",
                Message: "Webhook signature did not match payload.",
                Timestamp: parsed.Timestamp,
                SignatureCount: parsed.Signatures.Count,
                SkewSeconds: skew);
        }

        /// <summary>Returns <see langword="true"/> iff <c>X-Webhook-Signature</c> verifies in constant time.</summary>
        public static bool Verify(
            string rawBody,
            string? signatureHeader,
            string? secret,
            string? previousSecret = null,
            int toleranceSeconds = PaymosCatalog.DefaultWebhookToleranceSeconds,
            long? nowSeconds = null) =>
            VerifyDetailed(rawBody, signatureHeader, secret, previousSecret, toleranceSeconds, nowSeconds).Valid;

        /// <summary>
        /// Verifies <c>X-Webhook-Signature</c> over exact UTF-8 bytes, then parses and validates
        /// the canonical Paymos webhook event envelope (rejecting duplicate JSON keys and depth &gt; 32).
        /// </summary>
        public static PaymosWebhookEvent ParseEvent(
            string rawBody,
            string? signatureHeader,
            string? secret,
            string? previousSecret = null,
            int toleranceSeconds = PaymosCatalog.DefaultWebhookToleranceSeconds,
            long? nowSeconds = null,
            bool requireKnownEventType = false)
        {
            if (rawBody is null || PaymosRedactor.ContainsLoneSurrogate(rawBody))
            {
                throw new PaymosWebhookPayloadException("Webhook body must be valid UTF-8.", "invalid_utf8");
            }

            return ParseEvent(
                StrictUtf8.GetBytes(rawBody),
                signatureHeader,
                secret is null ? null : new[] { secret },
                previousSecret,
                toleranceSeconds,
                nowSeconds,
                requireKnownEventType);
        }

        /// <summary>
        /// Verifies <c>X-Webhook-Signature</c> over exact raw bytes, then decodes strict UTF-8 and validates
        /// the canonical Paymos webhook event envelope.
        /// </summary>
        public static PaymosWebhookEvent ParseEvent(
            ReadOnlySpan<byte> rawBodyBytes,
            string? signatureHeader,
            IEnumerable<string>? secrets,
            string? previousSecret = null,
            int toleranceSeconds = PaymosCatalog.DefaultWebhookToleranceSeconds,
            long? nowSeconds = null,
            bool requireKnownEventType = false)
        {
            var verification = VerifyDetailed(
                rawBodyBytes,
                signatureHeader,
                secrets,
                previousSecret,
                toleranceSeconds,
                nowSeconds);

            if (!verification.Valid)
            {
                throw new PaymosWebhookVerificationException(
                    string.IsNullOrEmpty(verification.Message) ? "Webhook signature verification failed." : verification.Message,
                    verification.Reason ?? "invalid_signature");
            }

            string bodyText;
            try
            {
                bodyText = StrictUtf8.GetString(rawBodyBytes);
            }
            catch (DecoderFallbackException)
            {
                throw new PaymosWebhookPayloadException("Webhook body is not valid UTF-8.", "invalid_utf8");
            }

            if (bodyText.Length > 0 && bodyText[0] == '\uFEFF')
            {
                bodyText = bodyText.Substring(1);
            }

            var jsonBytes = StrictUtf8.GetBytes(bodyText);
            ValidateJsonNoDuplicateKeysAndDepth(jsonBytes, MaxWebhookJsonDepth);

            JsonDocument doc;
            try
            {
                doc = JsonDocument.Parse(jsonBytes, new JsonDocumentOptions
                {
                    AllowTrailingCommas = false,
                    CommentHandling = JsonCommentHandling.Disallow,
                    MaxDepth = MaxWebhookJsonDepth,
                });
            }
            catch (JsonException)
            {
                throw new PaymosWebhookPayloadException("Webhook body is not valid JSON.", "invalid_json");
            }

            using (doc)
            {
                var root = doc.RootElement;
                if (root.ValueKind != JsonValueKind.Object)
                {
                    throw new PaymosWebhookPayloadException("Webhook payload must be a JSON object.", "invalid_payload");
                }

                if (!root.TryGetProperty("event_id", out var eventIdProp) || eventIdProp.ValueKind != JsonValueKind.String)
                {
                    throw new PaymosWebhookPayloadException("Webhook event_id must be a non-empty string.");
                }

                var eventId = eventIdProp.GetString()!;
                if (string.IsNullOrWhiteSpace(eventId) || eventId.Length > 256 || PaymosRedactor.ContainsControlChar(eventId))
                {
                    throw new PaymosWebhookPayloadException("Webhook event_id must be a non-empty string without controls.");
                }

                if (!root.TryGetProperty("event_type", out var eventTypeProp) || eventTypeProp.ValueKind != JsonValueKind.String)
                {
                    throw new PaymosWebhookPayloadException("Webhook event_type must be a non-empty string.");
                }

                var eventType = eventTypeProp.GetString()!;
                if (string.IsNullOrWhiteSpace(eventType) || eventType.Length > 128 || PaymosRedactor.ContainsControlChar(eventType))
                {
                    throw new PaymosWebhookPayloadException("Webhook event_type must be a non-empty string without controls.");
                }

                if (requireKnownEventType && !PaymosCatalog.IsWebhookEvent(eventType))
                {
                    throw new PaymosWebhookPayloadException("Unsupported Paymos webhook event_type.");
                }

                if (!root.TryGetProperty("version", out var versionProp)
                    || versionProp.ValueKind != JsonValueKind.Number
                    || !versionProp.TryGetInt32(out var version)
                    || version < 1)
                {
                    throw new PaymosWebhookPayloadException("Webhook version must be a positive integer.");
                }

                if (!root.TryGetProperty("occurred_at", out var occurredAtProp)
                    || occurredAtProp.ValueKind != JsonValueKind.Number
                    || !occurredAtProp.TryGetInt64(out var occurredAt)
                    || occurredAt <= 0
                    || occurredAt > PaymosCatalog.MaxUnixTimestamp)
                {
                    throw new PaymosWebhookPayloadException("Webhook occurred_at must be a positive Unix timestamp.");
                }

                if (!root.TryGetProperty("data", out var dataProp) || dataProp.ValueKind != JsonValueKind.Object)
                {
                    throw new PaymosWebhookPayloadException("Webhook data must be a JSON object.");
                }

                return new PaymosWebhookEvent(
                    EventId: eventId,
                    EventType: eventType,
                    Version: version,
                    OccurredAt: occurredAt,
                    Data: dataProp.Clone());
            }
        }

        private static readonly byte[] ConstantWorkDummyKey =
            StrictUtf8.GetBytes("paymos_constant_work_reject_key_0000000000000000");

        private static void RunConstantWorkRejectPass(ReadOnlySpan<byte> rawBodyBytes, string? signatureHeader)
        {
            if (rawBodyBytes.Length > PaymosCatalog.DefaultMaxWebhookBodyBytes || string.IsNullOrEmpty(signatureHeader))
            {
                return;
            }

            var parsed = ParseSignatureHeader(signatureHeader);
            if (parsed is null)
            {
                return;
            }

            var tsPrefix = Encoding.ASCII.GetBytes(parsed.TimestampString + ".");
            var signedPayload = new byte[tsPrefix.Length + rawBodyBytes.Length];
            Buffer.BlockCopy(tsPrefix, 0, signedPayload, 0, tsPrefix.Length);
            rawBodyBytes.CopyTo(signedPayload.AsSpan(tsPrefix.Length));

            var dummyExpected = HMACSHA256.HashData(ConstantWorkDummyKey, signedPayload);
            var discard = 0;
            for (var k = 0; k < parsed.Signatures.Count; k++)
            {
                var candidate = Convert.FromHexString(parsed.Signatures[k]);
                if (CryptographicOperations.FixedTimeEquals(candidate, dummyExpected))
                {
                    discard |= 1;
                }
            }

            _ = discard;
        }

        private static List<byte[]>? NormalizeWebhookSecrets(
            IEnumerable<string>? secrets,
            string? previousSecret,
            out bool hasNonEmptyCandidate)
        {
            hasNonEmptyCandidate = false;
            if (secrets is null)
            {
                return null;
            }

            var candidates = new List<string>();
            foreach (var item in secrets)
            {
                if (!string.IsNullOrEmpty(item))
                {
                    hasNonEmptyCandidate = true;
                }
                candidates.Add(item);
            }

            if (previousSecret is not null && previousSecret.Length > 0)
            {
                hasNonEmptyCandidate = true;
                candidates.Add(previousSecret);
            }

            if (candidates.Count == 0 || candidates.Count > MaxWebhookSecrets)
            {
                return null;
            }

            var result = new List<byte[]>(candidates.Count);
            var seen = new HashSet<string>(StringComparer.Ordinal);
            for (var i = 0; i < candidates.Count; i++)
            {
                string clean;
                try
                {
                    clean = PaymosRedactor.ValidateWebhookSecret(candidates[i]);
                }
                catch (PaymosConfigurationException)
                {
                    return null;
                }

                if (seen.Add(clean))
                {
                    result.Add(StrictUtf8.GetBytes(clean));
                }
            }

            return result.Count > 0 ? result : null;
        }

        private static void ValidateJsonNoDuplicateKeysAndDepth(byte[] jsonBytes, int maxDepth)
        {
            var reader = new Utf8JsonReader(jsonBytes, new JsonReaderOptions
            {
                AllowTrailingCommas = false,
                CommentHandling = JsonCommentHandling.Disallow,
                MaxDepth = maxDepth,
            });

            var objectKeyStack = new Stack<HashSet<string>>();
            var depth = 0;

            try
            {
                while (reader.Read())
                {
                    switch (reader.TokenType)
                    {
                        case JsonTokenType.StartObject:
                            depth++;
                            if (depth > maxDepth)
                            {
                                throw new PaymosWebhookPayloadException("Webhook JSON nesting depth exceeded.", "invalid_json");
                            }
                            objectKeyStack.Push(new HashSet<string>(StringComparer.Ordinal));
                            break;

                        case JsonTokenType.EndObject:
                            if (objectKeyStack.Count > 0)
                            {
                                objectKeyStack.Pop();
                            }
                            if (depth > 0)
                            {
                                depth--;
                            }
                            break;

                        case JsonTokenType.StartArray:
                            depth++;
                            if (depth > maxDepth)
                            {
                                throw new PaymosWebhookPayloadException("Webhook JSON nesting depth exceeded.", "invalid_json");
                            }
                            break;

                        case JsonTokenType.EndArray:
                            if (depth > 0)
                            {
                                depth--;
                            }
                            break;

                        case JsonTokenType.PropertyName:
                            var propName = reader.GetString() ?? string.Empty;
                            if (PaymosRedactor.ContainsLoneSurrogate(propName))
                            {
                                throw new PaymosWebhookPayloadException("Webhook JSON contains lone UTF-16 surrogate.", "invalid_json");
                            }
                            if (objectKeyStack.Count > 0 && !objectKeyStack.Peek().Add(propName))
                            {
                                throw new PaymosWebhookPayloadException("Webhook JSON contains duplicate object keys.", "invalid_json");
                            }
                            break;

                        case JsonTokenType.String:
                            var strVal = reader.GetString();
                            if (PaymosRedactor.ContainsLoneSurrogate(strVal))
                            {
                                throw new PaymosWebhookPayloadException("Webhook JSON contains lone UTF-16 surrogate.", "invalid_json");
                            }
                            break;
                    }
                }
            }
            catch (JsonException)
            {
                throw new PaymosWebhookPayloadException("Webhook body is not valid JSON.", "invalid_json");
            }
        }
    }

    /// <summary>
    /// Thread-safe bounded LRU+TTL deduplication store for Paymos webhook <c>event_id</c> values,
    /// strictly partitioned by <c>is_test</c> so Sandbox and Production events never collide.
    /// </summary>
    public sealed class PaymosWebhookDeduplicator
    {
        private readonly record struct PartitionKey(bool IsTest, string EventId);

        private readonly int _maxEntries;
        private readonly TimeSpan _ttl;
        private readonly TimeProvider _timeProvider;
        private readonly object _gate = new object();
        private readonly LinkedList<(PartitionKey Key, DateTimeOffset RecordedAt)> _lru =
            new LinkedList<(PartitionKey, DateTimeOffset)>();
        private readonly Dictionary<PartitionKey, LinkedListNode<(PartitionKey Key, DateTimeOffset RecordedAt)>> _index =
            new Dictionary<PartitionKey, LinkedListNode<(PartitionKey, DateTimeOffset)>>();

        /// <summary>Initializes a new bounded LRU+TTL <c>is_test</c>-partitioned webhook event deduplicator.</summary>
        public PaymosWebhookDeduplicator(
            int maxEntries = 10_000,
            TimeSpan? ttl = null,
            TimeProvider? timeProvider = null)
        {
            if (maxEntries < 1)
            {
                throw new ArgumentOutOfRangeException(nameof(maxEntries), "maxEntries must be >= 1.");
            }

            var resolvedTtl = ttl ?? TimeSpan.FromHours(24);
            if (resolvedTtl <= TimeSpan.Zero)
            {
                throw new ArgumentOutOfRangeException(nameof(ttl), "ttl must be positive.");
            }

            _maxEntries = maxEntries;
            _ttl = resolvedTtl;
            _timeProvider = timeProvider ?? TimeProvider.System;
        }

        /// <summary>Number of non-expired entries currently retained across both partitions.</summary>
        public int Count
        {
            get
            {
                lock (_gate)
                {
                    EvictExpiredLocked(_timeProvider.GetUtcNow());
                    return _index.Count;
                }
            }
        }

        /// <summary>
        /// Atomically records (<paramref name="isTest"/>, <paramref name="eventId"/>) if unseen and not expired;
        /// returns <see langword="true"/> if newly acquired, or <see langword="false"/> if already processed in that partition.
        /// </summary>
        public bool TryAcquire(string eventId, bool isTest = true)
        {
            ArgumentException.ThrowIfNullOrWhiteSpace(eventId);
            var key = new PartitionKey(isTest, eventId);
            var now = _timeProvider.GetUtcNow();

            lock (_gate)
            {
                EvictExpiredLocked(now);
                if (_index.TryGetValue(key, out var existing))
                {
                    if (now - existing.Value.RecordedAt <= _ttl)
                    {
                        _lru.Remove(existing);
                        _lru.AddLast(existing);
                        return false;
                    }

                    _lru.Remove(existing);
                    _index.Remove(key);
                }

                var node = new LinkedListNode<(PartitionKey, DateTimeOffset)>((key, now));
                _lru.AddLast(node);
                _index[key] = node;

                while (_index.Count > _maxEntries && _lru.First is not null)
                {
                    var oldest = _lru.First;
                    _lru.RemoveFirst();
                    _index.Remove(oldest.Value.Key);
                }

                return true;
            }
        }

        /// <summary>Returns <see langword="true"/> iff (<paramref name="isTest"/>, <paramref name="eventId"/>) is currently recorded and unexpired.</summary>
        public bool Contains(string eventId, bool isTest = true)
        {
            if (string.IsNullOrWhiteSpace(eventId))
            {
                return false;
            }

            var key = new PartitionKey(isTest, eventId);
            var now = _timeProvider.GetUtcNow();
            lock (_gate)
            {
                EvictExpiredLocked(now);
                return _index.ContainsKey(key);
            }
        }

        /// <summary>Removes (<paramref name="isTest"/>, <paramref name="eventId"/>) from the deduplication cache.</summary>
        public void Release(string eventId, bool isTest = true)
        {
            if (string.IsNullOrEmpty(eventId))
            {
                return;
            }

            var key = new PartitionKey(isTest, eventId);
            lock (_gate)
            {
                if (_index.TryGetValue(key, out var node))
                {
                    _lru.Remove(node);
                    _index.Remove(key);
                }
            }
        }

        /// <summary>Clears all entries from both partitions.</summary>
        public void Clear()
        {
            lock (_gate)
            {
                _lru.Clear();
                _index.Clear();
            }
        }

        private void EvictExpiredLocked(DateTimeOffset now)
        {
            var cutoff = now - _ttl;
            while (_lru.First is not null && _lru.First.Value.RecordedAt <= cutoff)
            {
                var oldest = _lru.First;
                _lru.RemoveFirst();
                _index.Remove(oldest.Value.Key);
            }
        }
    }
}
