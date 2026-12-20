using System;
using System.Collections.Generic;
using System.Collections.ObjectModel;
using System.IO;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;

namespace Paymos.Reqnroll
{
    /// <summary>Individual field validation entry inside an RFC 9457 Problem Details payload.</summary>
    public sealed record PaymosFieldError
    {
        /// <summary>Machine-readable field validation error code.</summary>
        public string Code { get; }

        /// <summary>Optional sanitized field name.</summary>
        public string? Field { get; }

        /// <summary>Sanitized human-readable validation message.</summary>
        public string Message { get; }

        /// <summary>Initializes a validated, secret-redacted <see cref="PaymosFieldError"/>.</summary>
        public PaymosFieldError(string code, string message, string? field = null, IEnumerable<string?>? secrets = null)
        {
            if (!PaymosProblemDetails.IsSafeCode(code, secrets))
            {
                throw new PaymosConfigurationException(
                    "Field error code must match ^[a-z0-9][a-z0-9_.-]{0,63}$ without embedded credentials.");
            }

            if (PaymosRedactor.ContainsLoneSurrogate(message) || PaymosRedactor.ContainsLoneSurrogate(field))
            {
                throw new PaymosConfigurationException("Field error text values must be valid UTF-8.");
            }

            var cleanedMsg = PaymosRedactor.RedactAndTruncate(message, 240, secrets);
            if (cleanedMsg.Length == 0)
            {
                throw new PaymosConfigurationException("Field error message must not be blank.");
            }

            var cleanedField = field is not null ? PaymosRedactor.RedactAndTruncate(field, 128, secrets) : string.Empty;

            Code = code;
            Message = cleanedMsg;
            Field = cleanedField.Length > 0 ? cleanedField : null;
        }
    }

    /// <summary>
    /// Canonical RFC 9457 Problem Details payload with fail-closed secret redaction.
    /// Always preserves top-level <see cref="Title"/>, <see cref="Detail"/>, <see cref="Code"/>,
    /// and <see cref="Field"/> strictly separate from <see cref="FieldErrors"/>.
    /// </summary>
    public sealed class PaymosProblemDetails
    {
        /// <summary>Maximum number of per-field errors permitted in a Problem Details payload.</summary>
        public const int MaxFieldErrors = 50;

        /// <summary>Maximum character length of top-level RFC 9457 <c>detail</c> text.</summary>
        public const int MaxTextLength = 512;

        /// <summary>Maximum UTF-8 byte size accepted when parsing an upstream Problem Details body.</summary>
        public const int MaxProblemBodyBytes = PaymosCatalog.DefaultMaxWebhookBodyBytes;

        /// <summary>Canonical RFC 9110 <c>WWW-Authenticate</c> value allowed on HTTP 401 responses.</summary>
        public const string CanonicalWwwAuthenticate = "HMAC-SHA256 realm=\"Paymos\"";

        private static readonly Regex ValidCodeRegex = new Regex(
            @"^[a-z0-9][a-z0-9_.-]{0,63}\z",
            RegexOptions.CultureInvariant | RegexOptions.Compiled);

        private static readonly Regex SafeFragmentRegex = new Regex(
            @"^[A-Za-z0-9_.-]{1,128}\z",
            RegexOptions.CultureInvariant | RegexOptions.Compiled);

        private static readonly Regex Rfc9110HeaderNameRegex = new Regex(
            @"^[!#$%&'*+\-.^_`|~0-9A-Za-z]{1,256}\z",
            RegexOptions.CultureInvariant | RegexOptions.Compiled);

        private static readonly Regex SensitiveHeaderRegex = new Regex(
            @"^(?:authorization|proxy-authorization|cookie|set-cookie|x-webhook-signature|x-.*(?:secret|token|key|signature))\z",
            RegexOptions.IgnoreCase | RegexOptions.CultureInvariant | RegexOptions.Compiled);

        private static readonly JsonDocumentOptions StrictJsonOptions = new JsonDocumentOptions
        {
            AllowTrailingCommas = false,
            CommentHandling = JsonCommentHandling.Disallow,
            MaxDepth = 32,
        };

        /// <summary>RFC 9457 problem type URI (<c>about:blank</c> or a safe <c>https://paymos.io/...</c> URI).</summary>
        public string Type { get; }

        /// <summary>Sanitized short human-readable summary of the problem type.</summary>
        public string Title { get; }

        /// <summary>HTTP status code (<c>400..599</c>).</summary>
        public int Status { get; }

        /// <summary>Sanitized explanation specific to this occurrence of the problem.</summary>
        public string Detail { get; }

        /// <summary>Optional machine-readable Paymos error code.</summary>
        public string? Code { get; }

        /// <summary>Optional top-level offending field name.</summary>
        public string? Field { get; }

        /// <summary>Optional problem instance identifier.</summary>
        public string? Instance { get; }

        /// <summary>Optional sanitized upstream trace identifier.</summary>
        public string? TraceId { get; }

        /// <summary>Per-field validation entries serialized as JSON <c>errors</c>.</summary>
        public IReadOnlyList<PaymosFieldError> FieldErrors { get; }

        /// <summary>Initializes a validated RFC 9457 <see cref="PaymosProblemDetails"/> instance.</summary>
        public PaymosProblemDetails(
            string type,
            string title,
            int status,
            string detail,
            string? code = null,
            string? field = null,
            string? instance = null,
            string? traceId = null,
            IReadOnlyList<PaymosFieldError>? fieldErrors = null,
            IEnumerable<string?>? secrets = null)
        {
            if (status is < 400 or > 599)
            {
                throw new PaymosConfigurationException("ProblemDetails.Status must be between 400 and 599.");
            }

            if (!IsValidTypeUri(type, secrets))
            {
                throw new PaymosConfigurationException(
                    "ProblemDetails.Type must be 'about:blank' or a safe https://paymos.io/... URI.");
            }

            if (code is not null && !IsSafeCode(code, secrets))
            {
                throw new PaymosConfigurationException("ProblemDetails.Code is invalid or contains credentials.");
            }

            if (PaymosRedactor.ContainsLoneSurrogate(title)
                || PaymosRedactor.ContainsLoneSurrogate(detail)
                || PaymosRedactor.ContainsLoneSurrogate(field)
                || PaymosRedactor.ContainsLoneSurrogate(instance)
                || PaymosRedactor.ContainsLoneSurrogate(traceId))
            {
                throw new PaymosConfigurationException("ProblemDetails text fields must be valid UTF-8.");
            }

            var safeTitle = PaymosRedactor.RedactAndTruncate(title, 160, secrets);
            if (safeTitle.Length == 0)
            {
                safeTitle = DefaultTitleForStatus(status);
            }

            var safeDetail = PaymosRedactor.RedactAndTruncate(detail, MaxTextLength, secrets);
            if (safeDetail.Length == 0)
            {
                safeDetail = safeTitle;
            }

            var safeField = field is not null ? PaymosRedactor.RedactAndTruncate(field, 128, secrets) : string.Empty;
            var safeInstance = instance is not null ? PaymosRedactor.RedactAndTruncate(instance, 256, secrets) : string.Empty;
            var safeTraceId = traceId is not null ? PaymosRedactor.RedactAndTruncate(traceId, 128, secrets) : string.Empty;

            var copiedErrors = new List<PaymosFieldError>();
            if (fieldErrors is not null)
            {
                if (fieldErrors.Count > MaxFieldErrors)
                {
                    throw new PaymosConfigurationException($"ProblemDetails field error count cannot exceed {MaxFieldErrors}.");
                }

                for (var i = 0; i < fieldErrors.Count; i++)
                {
                    var item = fieldErrors[i] ?? throw new PaymosConfigurationException("Field error entry must not be null.");
                    copiedErrors.Add(item);
                }
            }

            Type = type;
            Title = safeTitle;
            Status = status;
            Detail = safeDetail;
            Code = code;
            Field = safeField.Length > 0 ? safeField : null;
            Instance = safeInstance.Length > 0 ? safeInstance : null;
            TraceId = safeTraceId.Length > 0 ? safeTraceId : null;
            FieldErrors = Array.AsReadOnly(copiedErrors.ToArray());
        }

        /// <summary>Returns <see langword="true"/> iff <paramref name="code"/> is a safe machine-readable code without credentials.</summary>
        public static bool IsSafeCode(string? code, IEnumerable<string?>? secrets = null)
        {
            if (string.IsNullOrEmpty(code) || !ValidCodeRegex.IsMatch(code))
            {
                return false;
            }

            if (PaymosRedactor.ContainsAnchoredSecretPrefix(code))
            {
                return false;
            }

            return string.Equals(PaymosRedactor.RedactSecrets(code, secrets), code, StringComparison.Ordinal);
        }

        /// <summary>Returns <see langword="true"/> iff <paramref name="uri"/> is <c>about:blank</c> or a safe <c>https://paymos.io/...</c> URI.</summary>
        public static bool IsValidTypeUri(string? uri, IEnumerable<string?>? secrets = null)
        {
            if (string.IsNullOrEmpty(uri) || uri.Length > MaxTextLength)
            {
                return false;
            }

            if (string.Equals(uri, "about:blank", StringComparison.Ordinal))
            {
                return true;
            }

            if (!PaymosRedactor.IsAscii(uri) || PaymosRedactor.ContainsControlChar(uri))
            {
                return false;
            }

            if (uri.Contains('\\', StringComparison.Ordinal)
                || uri.Contains('@', StringComparison.Ordinal)
                || uri.Contains('?', StringComparison.Ordinal)
                || uri.Contains(' ', StringComparison.Ordinal)
                || uri.Contains('\t', StringComparison.Ordinal))
            {
                return false;
            }

            const string origin = "https://paymos.io";
            if (!uri.StartsWith(origin, StringComparison.Ordinal))
            {
                return false;
            }

            var rest = uri.Substring(origin.Length);
            string pathPart;
            string? fragmentPart = null;
            if (rest.Length == 0)
            {
                pathPart = "/";
            }
            else if (rest[0] == '/')
            {
                var hashIdx = rest.IndexOf('#');
                if (hashIdx >= 0)
                {
                    pathPart = rest.Substring(0, hashIdx);
                    fragmentPart = rest.Substring(hashIdx + 1);
                }
                else
                {
                    pathPart = rest;
                }
            }
            else if (rest[0] == '#')
            {
                pathPart = "/";
                fragmentPart = rest.Substring(1);
            }
            else
            {
                return false;
            }

            if (!Uri.TryCreate(uri, UriKind.Absolute, out var parsed)
                || !string.Equals(parsed.Scheme, Uri.UriSchemeHttps, StringComparison.Ordinal)
                || !string.Equals(parsed.Host, "paymos.io", StringComparison.Ordinal)
                || !parsed.IsDefaultPort
                || !string.IsNullOrEmpty(parsed.UserInfo)
                || !string.IsNullOrEmpty(parsed.Query))
            {
                return false;
            }

            try
            {
                PaymosCheckoutUrls.ValidateApiPath(pathPart);
            }
            catch (PaymosConfigurationException)
            {
                return false;
            }

            if (fragmentPart is not null && !SafeFragmentRegex.IsMatch(fragmentPart))
            {
                return false;
            }

            try
            {
                var (passes, exceeded) = PaymosCheckoutUrls.InspectMultiPassPercent(uri);
                if (exceeded)
                {
                    return false;
                }

                for (var i = 0; i < passes.Count; i++)
                {
                    var candidate = passes[i];
                    if (PaymosRedactor.ContainsControlChar(candidate)
                        || PaymosRedactor.ContainsAnchoredSecretPrefix(candidate)
                        || !string.Equals(PaymosRedactor.RedactSecrets(candidate, secrets), candidate, StringComparison.Ordinal))
                    {
                        return false;
                    }
                }
            }
            catch (PaymosConfigurationException)
            {
                return false;
            }

            return true;
        }

        /// <summary>Returns <c>https://paymos.io/docs/errors/codes#&lt;code&gt;</c> or the docs base URL.</summary>
        public static string BuildTypeUri(string? code) =>
            code is not null && IsSafeCode(code)
                ? PaymosCatalog.ProblemTypePrefix + code
                : PaymosCatalog.ErrorCodesDocsUrl;

        /// <summary>Returns the canonical Paymos error code for an HTTP status code.</summary>
        public static string DefaultCodeForStatus(int status)
        {
            var mapped = PaymosCatalog.GetHttpErrorCategory(status);
            if (mapped is not null)
            {
                return mapped;
            }

            return status switch
            {
                405 => "method_not_allowed",
                413 => "payload_too_large",
                415 => "unsupported_media_type",
                422 => "validation",
                502 => "bad_gateway",
                504 => "request_timeout",
                _ => "api_error",
            };
        }

        /// <summary>Returns a fixed safe human-readable title for an HTTP status code.</summary>
        public static string DefaultTitleForStatus(int status) =>
            PaymosCatalog.HttpStatusTitles.TryGetValue(status, out var title) ? title : "Paymos API Error";

        /// <summary>Returns <see langword="true"/> if <paramref name="headerName"/> is a sensitive credential/cookie header.</summary>
        public static bool IsSensitiveHeaderName(string? headerName) =>
            !string.IsNullOrEmpty(headerName) && SensitiveHeaderRegex.IsMatch(headerName);

        /// <summary>
        /// Returns mandatory RFC 9457 HTTP security response headers merged with safe extra headers
        /// (case-insensitive deduplication, stripping sensitive headers and non-canonical <c>WWW-Authenticate</c>).
        /// </summary>
        public static IReadOnlyDictionary<string, string> CreateResponseHeaders(
            IReadOnlyDictionary<string, string>? extraHeaders = null,
            int? httpStatus = null)
        {
            var headers = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
            {
                ["Content-Type"] = PaymosCatalog.ProblemContentType,
                ["X-Content-Type-Options"] = "nosniff",
                ["Cache-Control"] = "no-store",
            };

            if (extraHeaders is not null)
            {
                foreach (var pair in extraHeaders)
                {
                    if (string.IsNullOrEmpty(pair.Key)
                        || pair.Value is null
                        || !Rfc9110HeaderNameRegex.IsMatch(pair.Key)
                        || PaymosRedactor.ContainsControlChar(pair.Value)
                        || PaymosRedactor.ContainsLoneSurrogate(pair.Value))
                    {
                        continue;
                    }

                    var lowerKey = PaymosRedactor.ToAsciiLower(pair.Key);
                    if (lowerKey is "content-type" or "x-content-type-options" or "cache-control")
                    {
                        continue;
                    }

                    if (IsSensitiveHeaderName(lowerKey))
                    {
                        continue;
                    }

                    if (string.Equals(lowerKey, "www-authenticate", StringComparison.Ordinal))
                    {
                        if (httpStatus == 401 && string.Equals(pair.Value, CanonicalWwwAuthenticate, StringComparison.Ordinal))
                        {
                            headers.Remove("WWW-Authenticate");
                            headers["WWW-Authenticate"] = CanonicalWwwAuthenticate;
                        }
                        continue;
                    }

                    // Case-insensitive deduplication keeping latest canonical key.
                    headers.Remove(pair.Key);
                    headers[pair.Key] = PaymosRedactor.RedactSecrets(pair.Value);
                }
            }

            return new ReadOnlyDictionary<string, string>(headers);
        }

        /// <summary>Builds a sanitized local RFC 9457 <see cref="PaymosProblemDetails"/> payload.</summary>
        public static PaymosProblemDetails Build(
            int status,
            string code,
            string detail,
            string? title = null,
            string? field = null,
            string? instance = null,
            string? traceId = null,
            IReadOnlyList<PaymosFieldError>? fieldErrors = null,
            IEnumerable<string?>? secrets = null)
        {
            if (status is < 400 or > 599)
            {
                throw new PaymosConfigurationException("ProblemDetails status must be between 400 and 599.");
            }

            var safeCode = IsSafeCode(code, secrets) ? code : DefaultCodeForStatus(status);
            var safeTitle = title ?? DefaultTitleForStatus(status);
            return new PaymosProblemDetails(
                type: BuildTypeUri(safeCode),
                title: safeTitle,
                status: status,
                detail: detail,
                code: safeCode,
                field: field,
                instance: instance,
                traceId: traceId,
                fieldErrors: fieldErrors,
                secrets: secrets);
        }

        /// <summary>
        /// Maps a failed <see cref="PaymosWebhookVerificationResult"/> to a canonical, fixed-detail RFC 9457
        /// <see cref="PaymosProblemDetails"/> response without exposing raw secrets or raw upstream exceptions.
        /// </summary>
        public static PaymosProblemDetails FromWebhookFailure(string? reason)
        {
            return reason switch
            {
                "missing_signature" => Build(
                    status: 401,
                    code: "missing_signature",
                    detail: "Missing required X-Webhook-Signature header."),
                "signature_mismatch" => Build(
                    status: 401,
                    code: "invalid_signature",
                    detail: "Webhook signature verification failed."),
                "timestamp_skew" => Build(
                    status: 401,
                    code: "timestamp_expired",
                    detail: "Webhook timestamp is outside the permitted replay tolerance window."),
                "malformed_header" => Build(
                    status: 400,
                    code: "invalid_header",
                    detail: "Malformed X-Webhook-Signature header format."),
                "forbidden_legacy_header" => Build(
                    status: 400,
                    code: "forbidden_legacy_header",
                    detail: "Non-canonical webhook signature header is forbidden; send only X-Webhook-Signature."),
                "duplicate_header" => Build(
                    status: 400,
                    code: "duplicate_header",
                    detail: "Duplicate X-Webhook-Signature headers are forbidden."),
                "invalid_header_name" => Build(
                    status: 400,
                    code: "invalid_header",
                    detail: "HTTP header name violates RFC 9110 syntax."),
                "payload_too_large" => Build(
                    status: 413,
                    code: "payload_too_large",
                    detail: "Webhook request payload exceeds the maximum permitted byte size."),
                "invalid_utf8" or "invalid_json" or "invalid_payload" or "invalid_body" => Build(
                    status: 400,
                    code: "invalid_payload",
                    detail: "Webhook request payload failed strict UTF-8 or JSON schema validation."),
                "invalid_secret" or "invalid_tolerance" or "invalid_timestamp" => Build(
                    status: 500,
                    code: "server",
                    detail: "Webhook verifier configuration is invalid."),
                _ => Build(
                    status: 401,
                    code: "invalid_signature",
                    detail: "Webhook signature verification failed."),
            };
        }

        /// <summary>
        /// Strictly parses a Paymos RFC 9457 Problem Details JSON body, returning <see langword="null"/>
        /// when malformed, oversized, duplicate-keyed, excessively nested, over <see cref="MaxFieldErrors"/>,
        /// non-object, or status-mismatched.
        /// </summary>
        public static PaymosProblemDetails? Parse(
            string? rawBody,
            int? expectedStatus = null,
            IEnumerable<string?>? secrets = null)
        {
            if (string.IsNullOrWhiteSpace(rawBody) || rawBody.Length > MaxProblemBodyBytes)
            {
                return null;
            }

            if (PaymosRedactor.ContainsLoneSurrogate(rawBody))
            {
                return null;
            }

            var utf8Bytes = Encoding.UTF8.GetBytes(rawBody);
            if (utf8Bytes.Length > MaxProblemBodyBytes)
            {
                return null;
            }

            if (expectedStatus is { } exp && exp is < 400 or > 599)
            {
                return null;
            }

            if (!HasNoDuplicateKeysWithinDepth(utf8Bytes, StrictJsonOptions.MaxDepth))
            {
                return null;
            }

            JsonDocument doc;
            try
            {
                doc = JsonDocument.Parse(utf8Bytes, StrictJsonOptions);
            }
            catch (JsonException)
            {
                return null;
            }

            using (doc)
            {
                if (doc.RootElement.ValueKind != JsonValueKind.Object)
                {
                    return null;
                }

                var root = doc.RootElement;
                int? bodyStatus = null;
                if (root.TryGetProperty("status", out var statusProp) && statusProp.ValueKind != JsonValueKind.Null)
                {
                    if (statusProp.ValueKind != JsonValueKind.Number || !statusProp.TryGetInt32(out var parsedStatus) || parsedStatus is < 400 or > 599)
                    {
                        return null;
                    }

                    bodyStatus = parsedStatus;
                    if (expectedStatus.HasValue && bodyStatus.Value != expectedStatus.Value)
                    {
                        return null;
                    }
                }

                var resolvedStatus = bodyStatus ?? expectedStatus;
                if (!resolvedStatus.HasValue || resolvedStatus.Value is < 400 or > 599)
                {
                    return null;
                }

                string resolvedType;
                if (!root.TryGetProperty("type", out var typeProp) || typeProp.ValueKind == JsonValueKind.Null)
                {
                    resolvedType = "about:blank";
                }
                else if (typeProp.ValueKind == JsonValueKind.String && IsValidTypeUri(typeProp.GetString(), secrets))
                {
                    resolvedType = typeProp.GetString()!;
                }
                else
                {
                    return null;
                }

                string? resolvedCode;
                if (!root.TryGetProperty("code", out var codeProp) || codeProp.ValueKind == JsonValueKind.Null)
                {
                    resolvedCode = null;
                }
                else if (codeProp.ValueKind == JsonValueKind.String && IsSafeCode(codeProp.GetString(), secrets))
                {
                    resolvedCode = codeProp.GetString()!;
                }
                else
                {
                    return null;
                }

                if (!TryReadOptionalString(root, "title", out var rawTitle)
                    || !TryReadOptionalString(root, "detail", out var rawDetail)
                    || !TryReadOptionalString(root, "field", out var rawField)
                    || !TryReadOptionalString(root, "instance", out var rawInstance)
                    || !TryReadOptionalString(root, "trace_id", out var rawTraceId))
                {
                    return null;
                }

                var parsedFieldErrors = new List<PaymosFieldError>();
                if (root.TryGetProperty("errors", out var errorsProp) && errorsProp.ValueKind != JsonValueKind.Null)
                {
                    if (errorsProp.ValueKind != JsonValueKind.Array)
                    {
                        return null;
                    }

                    foreach (var item in errorsProp.EnumerateArray())
                    {
                        if (parsedFieldErrors.Count >= MaxFieldErrors)
                        {
                            return null;
                        }

                        if (item.ValueKind != JsonValueKind.Object)
                        {
                            return null;
                        }

                        if (!item.TryGetProperty("code", out var itemCodeProp)
                            || itemCodeProp.ValueKind != JsonValueKind.String
                            || !item.TryGetProperty("message", out var itemMsgProp)
                            || itemMsgProp.ValueKind != JsonValueKind.String)
                        {
                            return null;
                        }

                        if (!TryReadOptionalString(item, "field", out var itemField))
                        {
                            return null;
                        }

                        var itemCode = itemCodeProp.GetString();
                        var itemMsg = itemMsgProp.GetString();
                        if (!IsSafeCode(itemCode, secrets))
                        {
                            return null;
                        }

                        var cleanedMsg = PaymosRedactor.RedactAndTruncate(itemMsg, 240, secrets);
                        if (cleanedMsg.Length == 0)
                        {
                            return null;
                        }

                        parsedFieldErrors.Add(new PaymosFieldError(itemCode!, cleanedMsg, itemField, secrets));
                    }
                }

                var cleanedTitle = rawTitle is not null ? PaymosRedactor.RedactAndTruncate(rawTitle, 160, secrets) : string.Empty;
                var cleanedDetail = rawDetail is not null ? PaymosRedactor.RedactAndTruncate(rawDetail, MaxTextLength, secrets) : string.Empty;
                var hasMarker = cleanedTitle.Length > 0
                    || cleanedDetail.Length > 0
                    || resolvedCode is not null
                    || parsedFieldErrors.Count > 0;

                if (!hasMarker)
                {
                    return null;
                }

                var finalTitle = cleanedTitle.Length > 0 ? cleanedTitle : DefaultTitleForStatus(resolvedStatus.Value);
                var finalDetail = cleanedDetail.Length > 0 ? cleanedDetail : finalTitle;

                return new PaymosProblemDetails(
                    type: resolvedType,
                    title: finalTitle,
                    status: resolvedStatus.Value,
                    detail: finalDetail,
                    code: resolvedCode,
                    field: rawField,
                    instance: rawInstance,
                    traceId: rawTraceId,
                    fieldErrors: parsedFieldErrors,
                    secrets: secrets);
            }
        }

        /// <summary>
        /// Parses an RFC 9457 Problem Details body or synthesizes a safe fixed fallback without leaking raw bodies.
        /// </summary>
        public static PaymosProblemDetails ParseOrFallback(
            int httpStatus,
            string? rawBody,
            IEnumerable<string?>? secrets = null)
        {
            var baseStatus = httpStatus is >= 400 and <= 599 ? httpStatus : 502;
            var strict = Parse(rawBody, baseStatus, secrets);
            if (strict is not null)
            {
                return strict;
            }

            if (!string.IsNullOrWhiteSpace(rawBody)
                && rawBody.Length <= MaxProblemBodyBytes
                && !PaymosRedactor.ContainsLoneSurrogate(rawBody)
                && Encoding.UTF8.GetByteCount(rawBody) <= MaxProblemBodyBytes)
            {
                try
                {
                    using var doc = JsonDocument.Parse(rawBody, StrictJsonOptions);
                    if (doc.RootElement.ValueKind == JsonValueKind.Object)
                    {
                        var root = doc.RootElement;
                        var rawTitle = GetStringOrNull(root, "title");
                        var rawDetail = GetStringOrNull(root, "detail");
                        var rawCode = GetStringOrNull(root, "code");
                        var rawType = GetStringOrNull(root, "type");
                        var rawField = GetStringOrNull(root, "field");
                        var rawTraceId = GetStringOrNull(root, "trace_id");

                        var cleanedTitle = rawTitle is not null ? PaymosRedactor.RedactAndTruncate(rawTitle, 160, secrets) : string.Empty;
                        var cleanedDetail = rawDetail is not null ? PaymosRedactor.RedactAndTruncate(rawDetail, MaxTextLength, secrets) : string.Empty;

                        var recoveredErrors = new List<PaymosFieldError>();
                        if (root.TryGetProperty("errors", out var errorsProp) && errorsProp.ValueKind == JsonValueKind.Array)
                        {
                            foreach (var item in errorsProp.EnumerateArray())
                            {
                                if (recoveredErrors.Count >= MaxFieldErrors)
                                {
                                    break;
                                }

                                if (item.ValueKind != JsonValueKind.Object)
                                {
                                    continue;
                                }

                                var itemCode = GetStringOrNull(item, "code");
                                var itemMsg = GetStringOrNull(item, "message");
                                var itemField = GetStringOrNull(item, "field");
                                if (itemCode is null || itemMsg is null)
                                {
                                    continue;
                                }

                                var cleanedMsg = PaymosRedactor.RedactAndTruncate(itemMsg, 240, secrets);
                                if (cleanedMsg.Length == 0)
                                {
                                    continue;
                                }

                                var safeItemCode = IsSafeCode(itemCode, secrets) ? itemCode : DefaultCodeForStatus(baseStatus);
                                recoveredErrors.Add(new PaymosFieldError(safeItemCode, cleanedMsg, itemField, secrets));
                            }
                        }

                        if (cleanedTitle.Length > 0
                            || cleanedDetail.Length > 0
                            || IsSafeCode(rawCode, secrets)
                            || recoveredErrors.Count > 0)
                        {
                            var safeCode = IsSafeCode(rawCode, secrets) ? rawCode! : DefaultCodeForStatus(baseStatus);
                            var safeType = IsValidTypeUri(rawType, secrets) ? rawType! : BuildTypeUri(safeCode);
                            var safeTitle = cleanedTitle.Length > 0 ? cleanedTitle : DefaultTitleForStatus(baseStatus);
                            var safeDetail = cleanedDetail.Length > 0 ? cleanedDetail : safeTitle;

                            return new PaymosProblemDetails(
                                type: safeType,
                                title: safeTitle,
                                status: baseStatus,
                                detail: safeDetail,
                                code: safeCode,
                                field: rawField,
                                traceId: rawTraceId,
                                fieldErrors: recoveredErrors,
                                secrets: secrets);
                        }
                    }
                }
                catch (JsonException)
                {
                    // Fall through to fixed safe fallback.
                }
            }

            var fallbackCode = DefaultCodeForStatus(baseStatus);
            var fallbackTitle = DefaultTitleForStatus(baseStatus);
            return new PaymosProblemDetails(
                type: BuildTypeUri(fallbackCode),
                title: fallbackTitle,
                status: baseStatus,
                detail: $"Paymos API returned HTTP {baseStatus} ({fallbackTitle}).",
                code: fallbackCode);
        }

        /// <summary>Serializes this RFC 9457 payload to compact UTF-8 JSON.</summary>
        public string ToJson()
        {
            using var ms = new MemoryStream();
            using (var writer = new Utf8JsonWriter(ms))
            {
                writer.WriteStartObject();
                writer.WriteString("type", Type);
                writer.WriteString("title", Title);
                writer.WriteNumber("status", Status);
                writer.WriteString("detail", Detail);
                if (Code is not null)
                {
                    writer.WriteString("code", Code);
                }
                if (Field is not null)
                {
                    writer.WriteString("field", Field);
                }
                if (Instance is not null)
                {
                    writer.WriteString("instance", Instance);
                }
                if (TraceId is not null)
                {
                    writer.WriteString("trace_id", TraceId);
                }
                if (FieldErrors.Count > 0)
                {
                    writer.WriteStartArray("errors");
                    for (var i = 0; i < FieldErrors.Count; i++)
                    {
                        var item = FieldErrors[i];
                        writer.WriteStartObject();
                        writer.WriteString("code", item.Code);
                        if (item.Field is not null)
                        {
                            writer.WriteString("field", item.Field);
                        }
                        writer.WriteString("message", item.Message);
                        writer.WriteEndObject();
                    }
                    writer.WriteEndArray();
                }
                writer.WriteEndObject();
            }

            return Encoding.UTF8.GetString(ms.ToArray());
        }

        /// <summary>Formats a concise secret-safe single-line summary keeping top-level fields separate from per-field errors.</summary>
        public string ToSafeSummary()
        {
            var sb = new StringBuilder();
            sb.Append("HTTP ").Append(Status);
            if (Code is not null)
            {
                sb.Append(" [").Append(Code).Append(']');
            }

            sb.Append(' ').Append(Detail.Length > 0 ? Detail : Title);
            if (Field is not null)
            {
                sb.Append(" (field: ").Append(Field).Append(')');
            }
            else if (FieldErrors.Count > 0)
            {
                var noun = FieldErrors.Count == 1 ? "field error" : "field errors";
                sb.Append(" (").Append(FieldErrors.Count).Append(' ').Append(noun).Append(')');
            }

            return sb.ToString();
        }

        /// <inheritdoc />
        public override string ToString() => ToSafeSummary();

        private static bool HasNoDuplicateKeysWithinDepth(byte[] jsonBytes, int maxDepth)
        {
            var reader = new Utf8JsonReader(jsonBytes, new JsonReaderOptions
            {
                AllowTrailingCommas = false,
                CommentHandling = JsonCommentHandling.Disallow,
                MaxDepth = maxDepth,
            });

            var stack = new Stack<HashSet<string>>();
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
                                return false;
                            }
                            stack.Push(new HashSet<string>(StringComparer.Ordinal));
                            break;

                        case JsonTokenType.EndObject:
                            if (stack.Count > 0)
                            {
                                stack.Pop();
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
                                return false;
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
                            if (stack.Count > 0 && !stack.Peek().Add(propName))
                            {
                                return false;
                            }
                            break;
                    }
                }
            }
            catch (JsonException)
            {
                return false;
            }

            return true;
        }

        private static bool TryReadOptionalString(JsonElement obj, string propertyName, out string? value)
        {
            value = null;
            if (!obj.TryGetProperty(propertyName, out var prop) || prop.ValueKind == JsonValueKind.Null)
            {
                return true;
            }

            if (prop.ValueKind != JsonValueKind.String)
            {
                return false;
            }

            value = prop.GetString();
            return true;
        }

        private static string? GetStringOrNull(JsonElement obj, string propertyName) =>
            obj.TryGetProperty(propertyName, out var prop) && prop.ValueKind == JsonValueKind.String
                ? prop.GetString()
                : null;
    }
}
