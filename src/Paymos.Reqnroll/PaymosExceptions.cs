using System;
using System.Collections.Generic;
using System.Collections.ObjectModel;

namespace Paymos.Reqnroll
{
    /// <summary>Base exception for all <c>Paymos.Reqnroll</c> errors (always secret-redacted).</summary>
    public class PaymosException : Exception
    {
        /// <summary>Initializes a new <see cref="PaymosException"/> with a secret-redacted message.</summary>
        public PaymosException(
            string message,
            Exception? innerException = null,
            IEnumerable<string?>? secrets = null)
            : base(PaymosRedactor.RedactSecrets(message, secrets), innerException)
        {
        }
    }

    /// <summary>Raised when credentials, API origin, route policy, or request arguments fail validation.</summary>
    public sealed class PaymosConfigurationException : PaymosException
    {
        /// <summary>Initializes a new <see cref="PaymosConfigurationException"/>.</summary>
        public PaymosConfigurationException(
            string message,
            Exception? innerException = null,
            IEnumerable<string?>? secrets = null)
            : base(message, innerException, secrets)
        {
        }
    }

    /// <summary>Raised when a Reqnroll BDD assertion on Paymos state or webhook delivery fails.</summary>
    public sealed class PaymosScenarioAssertionException : PaymosException
    {
        /// <summary>Initializes a new <see cref="PaymosScenarioAssertionException"/> with a secret-redacted message.</summary>
        public PaymosScenarioAssertionException(
            string message,
            Exception? innerException = null,
            IEnumerable<string?>? secrets = null)
            : base(message, innerException, secrets)
        {
        }
    }

    /// <summary>Raised when the Paymos Merchant API returns a non-2xx HTTP status code.</summary>
    public sealed class PaymosApiException : PaymosException
    {
        /// <summary>HTTP status code returned by the API.</summary>
        public int StatusCode { get; }

        /// <summary>Parsed or safely synthesized RFC 9457 <see cref="PaymosProblemDetails"/> payload.</summary>
        public PaymosProblemDetails Problem { get; }

        /// <summary>Top-level machine-readable error code, if present.</summary>
        public string? ErrorCode => Problem.Code;

        /// <summary>Top-level field identifier, if present.</summary>
        public string? Field => Problem.Field;

        /// <summary>Sanitized RFC 9457 title.</summary>
        public string Title => Problem.Title;

        /// <summary>Sanitized RFC 9457 detail message.</summary>
        public string Detail => Problem.Detail;

        /// <summary>Sanitized trace identifier, if present.</summary>
        public string? TraceId => Problem.TraceId;

        /// <summary>Sanitized per-field validation errors, kept separate from top-level fields.</summary>
        public IReadOnlyList<PaymosFieldError> FieldErrors => Problem.FieldErrors;

        /// <summary>Sanitized response headers (lowercase keys).</summary>
        public IReadOnlyDictionary<string, string> Headers { get; }

        /// <summary>Optional parsed <c>Retry-After</c> duration in seconds.</summary>
        public int? RetryAfterSeconds { get; }

        /// <summary>Initializes a new <see cref="PaymosApiException"/> from an HTTP status, body, and headers.</summary>
        public PaymosApiException(
            int statusCode,
            string? rawBody,
            IReadOnlyDictionary<string, string>? headers = null,
            IEnumerable<string?>? secrets = null,
            int? retryAfterSeconds = null)
            : this(
                statusCode,
                PaymosProblemDetails.ParseOrFallback(statusCode, rawBody, secrets),
                headers,
                secrets,
                retryAfterSeconds)
        {
        }

        private PaymosApiException(
            int statusCode,
            PaymosProblemDetails problem,
            IReadOnlyDictionary<string, string>? headers,
            IEnumerable<string?>? secrets,
            int? retryAfterSeconds)
            : base(problem.ToSafeSummary(), null, secrets)
        {
            StatusCode = statusCode;
            Problem = problem;
            RetryAfterSeconds = retryAfterSeconds;

            var safeHeaders = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            if (headers is not null)
            {
                foreach (var pair in headers)
                {
                    if (!PaymosProblemDetails.IsSensitiveHeaderName(pair.Key))
                    {
                        safeHeaders[PaymosRedactor.ToAsciiLower(pair.Key)] =
                            PaymosRedactor.RedactSecrets(pair.Value, secrets);
                    }
                }
            }

            Headers = new ReadOnlyDictionary<string, string>(safeHeaders);
        }
    }

    /// <summary>Raised when <c>X-Webhook-Signature</c> verification fails.</summary>
    public sealed class PaymosWebhookVerificationException : PaymosException
    {
        /// <summary>Machine-readable verification failure reason.</summary>
        public string Reason { get; }

        /// <summary>Initializes a new <see cref="PaymosWebhookVerificationException"/>.</summary>
        public PaymosWebhookVerificationException(string message, string reason = "invalid_signature")
            : base(message)
        {
            Reason = reason;
        }
    }

    /// <summary>Raised when a verified webhook body fails strict UTF-8, JSON, or envelope validation.</summary>
    public sealed class PaymosWebhookPayloadException : PaymosException
    {
        /// <summary>Machine-readable payload failure reason.</summary>
        public string Reason { get; }

        /// <summary>Initializes a new <see cref="PaymosWebhookPayloadException"/>.</summary>
        public PaymosWebhookPayloadException(string message, string reason = "invalid_payload")
            : base(message)
        {
            Reason = reason;
        }
    }
}
