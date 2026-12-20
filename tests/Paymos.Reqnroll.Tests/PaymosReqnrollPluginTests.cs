using System;
using System.Collections.Generic;
using System.Linq;
using Reqnroll;
using Reqnroll.BoDi;
using Reqnroll.Configuration;
using Reqnroll.Plugins;
using Reqnroll.UnitTestProvider;
using Xunit;

namespace Paymos.Reqnroll.Tests
{
    public sealed class PaymosReqnrollPluginTests
    {
        private sealed class CapturingOutputHelper : IReqnrollOutputHelper
        {
            public List<string> Lines { get; } = new List<string>();
            public List<string> Attachments { get; } = new List<string>();

            public void WriteLine(string message) => Lines.Add(message);
            public void WriteLine(string format, params object[] args) => Lines.Add(string.Format(format, args));
            public void AddAttachment(string filePath) => Attachments.Add(filePath);
        }

        [Fact]
        public void RuntimePluginAttribute_IsDeclaredAndRegistersStepAssembly()
        {
            var attrs = typeof(PaymosReqnrollPlugin).Assembly
                .GetCustomAttributes(typeof(RuntimePluginAttribute), inherit: false)
                .Cast<RuntimePluginAttribute>()
                .ToArray();

            var attr = Assert.Single(attrs);
            Assert.Equal(typeof(PaymosReqnrollPlugin), attr.PluginType);

            var events = new RuntimePluginEvents();
            var plugin = new PaymosReqnrollPlugin();
            plugin.Initialize(events, new RuntimePluginParameters(), new UnitTestProviderConfiguration());

            var config = ConfigurationLoader.GetDefault();
            events.RaiseConfigurationDefaults(config);

            Assert.Contains(typeof(PaymosReqnrollPlugin).Assembly.GetName().Name, config.AdditionalStepAssemblies);
        }

        [Fact]
        public void CustomizeScenarioDependencies_IsolatesPerScenarioStateAndRedactsOutput()
        {
            var events = new RuntimePluginEvents();
            var plugin = new PaymosReqnrollPlugin();
            plugin.Initialize(events, new RuntimePluginParameters(), new UnitTestProviderConfiguration());

            var threadContainer = new ObjectContainer();
            var rawOutput = new CapturingOutputHelper();
            threadContainer.RegisterInstanceAs<IReqnrollOutputHelper>(rawOutput);

            var scenarioContainerA = new ObjectContainer(threadContainer);
            var scenarioContainerB = new ObjectContainer(threadContainer);
            events.RaiseCustomizeScenarioDependencies(scenarioContainerA);
            events.RaiseCustomizeScenarioDependencies(scenarioContainerB);

            var harnessA = scenarioContainerA.Resolve<IPaymosScenarioHarness>();
            var harnessB = scenarioContainerB.Resolve<IPaymosScenarioHarness>();
            Assert.NotSame(harnessA, harnessB);

            var secretA = harnessA.ConfigureSandboxWebhookSecret();
            var outputA = scenarioContainerA.Resolve<IReqnrollOutputHelper>();
            Assert.IsType<PaymosRedactingOutputHelper>(outputA);

            outputA.WriteLine($"Leaked test secret={secretA} api={harnessA.SandboxApiSecret}");
            var loggedLine = Assert.Single(rawOutput.Lines);
            Assert.DoesNotContain(secretA, loggedLine, StringComparison.Ordinal);
            Assert.DoesNotContain(harnessA.SandboxApiSecret, loggedLine, StringComparison.Ordinal);
            Assert.Contains(PaymosRedactor.Redacted, loggedLine, StringComparison.Ordinal);

            // Attachment path containing credential prefix is rejected fail-closed
            Assert.Throws<PaymosConfigurationException>(() => outputA.AddAttachment("logs/sk_test_dump.txt"));
            outputA.AddAttachment("reports/invoice-summary.json");
            Assert.Single(rawOutput.Attachments);
        }

        [Fact]
        public void DeterministicFixtures_AreReproducibleAcrossRunsWithSameSeed()
        {
            var a = new PaymosDeterministicFixtures(0x12345678ABCDEF01UL);
            var b = new PaymosDeterministicFixtures(0x12345678ABCDEF01UL);

            var invA = a.CreateSandboxInvoice("paid", "42.50", "USDT", "TON");
            var invB = b.CreateSandboxInvoice("paid", "42.50", "USDT", "TON");

            Assert.Equal(invA.InvoiceId, invB.InvoiceId);
            Assert.Equal(invA.ProjectId, invB.ProjectId);
            Assert.Equal(invA.PaymentUrl, invB.PaymentUrl);
            Assert.Equal(invA.Payment!.Address, invB.Payment!.Address);
            Assert.Equal(-239L, invA.Payment.ChainId);
            Assert.True(invA.IsTest);
        }
    }
}
