using System;
using System.Collections.Generic;
using System.Globalization;
using Reqnroll;

namespace Paymos.Reqnroll
{
    /// <summary>
    /// Decorating <see cref="IReqnrollOutputHelper"/> that automatically scrubs Paymos API keys, signing secrets,
    /// webhook secrets, auth headers, <c>v1=</c> hex signatures, and scenario-registered runtime secrets via
    /// <see cref="PaymosRedactor"/> before writing to LivingDoc, TRX, or test runner logs.
    /// </summary>
    public sealed class PaymosRedactingOutputHelper : IReqnrollOutputHelper
    {
        private readonly IReqnrollOutputHelper _inner;
        private readonly IPaymosScenarioHarness _harness;
        private readonly List<string> _capturedLines = new List<string>();
        private readonly object _gate = new object();

        /// <summary>Initializes a new secret-redacting output helper wrapping <paramref name="inner"/>.</summary>
        public PaymosRedactingOutputHelper(IReqnrollOutputHelper inner, IPaymosScenarioHarness harness)
        {
            _inner = inner ?? throw new ArgumentNullException(nameof(inner));
            _harness = harness ?? throw new ArgumentNullException(nameof(harness));
        }

        internal IReqnrollOutputHelper Inner => _inner;

        internal IPaymosScenarioHarness Harness => _harness;

        /// <summary>Snapshot of redacted output lines emitted during the current scenario.</summary>
        public IReadOnlyList<string> CapturedLines
        {
            get
            {
                lock (_gate)
                {
                    return Array.AsReadOnly(_capturedLines.ToArray());
                }
            }
        }

        /// <inheritdoc />
        public void WriteLine(string message)
        {
            var safe = PaymosRedactor.RedactSecrets(message, _harness.GetRegisteredSecrets());
            lock (_gate)
            {
                _capturedLines.Add(safe);
            }
            _inner.WriteLine(safe);
        }

        /// <inheritdoc />
        public void WriteLine(string format, params object[] args)
        {
            if (format is null)
            {
                WriteLine(string.Empty);
                return;
            }

            if (args is null || args.Length == 0)
            {
                WriteLine(format);
                return;
            }

            try
            {
                var formatted = string.Format(CultureInfo.InvariantCulture, format, args);
                WriteLine(formatted);
            }
            catch (FormatException)
            {
                var secrets = _harness.GetRegisteredSecrets();
                var safeFormat = PaymosRedactor.RedactSecrets(format, secrets);
                var safeArgs = new string[args.Length];
                for (var i = 0; i < args.Length; i++)
                {
                    safeArgs[i] = PaymosRedactor.RedactSecrets(
                        Convert.ToString(args[i], CultureInfo.InvariantCulture) ?? string.Empty,
                        secrets);
                }

                WriteLine(string.Concat(safeFormat, " [", string.Join(", ", safeArgs), "]"));
            }
        }

        /// <inheritdoc />
        public void AddAttachment(string filePath)
        {
            if (string.IsNullOrWhiteSpace(filePath)
                || PaymosRedactor.ContainsControlChar(filePath)
                || PaymosRedactor.ContainsLoneSurrogate(filePath)
                || PaymosRedactor.ContainsAnchoredSecretPrefix(filePath)
                || !string.Equals(
                    PaymosRedactor.RedactSecrets(filePath, _harness.GetRegisteredSecrets()),
                    filePath,
                    StringComparison.Ordinal))
            {
                throw new PaymosConfigurationException("Attachment file path must not contain control characters, lone surrogates, or secrets.");
            }

            _inner.AddAttachment(filePath);
        }
    }
}
