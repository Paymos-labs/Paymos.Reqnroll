using System;
using Reqnroll;
using Reqnroll.BoDi;
using Reqnroll.Plugins;
using Reqnroll.UnitTestProvider;

[assembly: RuntimePlugin(typeof(Paymos.Reqnroll.PaymosReqnrollPlugin))]

namespace Paymos.Reqnroll
{
    /// <summary>
    /// Official Reqnroll v2 runtime plugin for Paymos payment BDD testing.
    /// Automatically registers <see cref="PaymosStepDefinitions"/>, isolates per-scenario Sandbox harnesses
    /// (<see cref="IPaymosScenarioHarness"/> / <see cref="PaymosScenarioContext"/> / <see cref="PaymosWebhookTestContext"/>)
    /// in Reqnroll's BoDi container, and decorates <see cref="IReqnrollOutputHelper"/> with automatic secret redaction.
    /// </summary>
    public sealed class PaymosReqnrollPlugin : IRuntimePlugin
    {
        /// <inheritdoc />
        public void Initialize(
            RuntimePluginEvents runtimePluginEvents,
            RuntimePluginParameters runtimePluginParameters,
            UnitTestProviderConfiguration unitTestProviderConfiguration)
        {
            ArgumentNullException.ThrowIfNull(runtimePluginEvents);
            runtimePluginEvents.ConfigurationDefaults += OnConfigurationDefaults;
            runtimePluginEvents.CustomizeScenarioDependencies += OnCustomizeScenarioDependencies;
        }

        private static void OnConfigurationDefaults(object? sender, ConfigurationDefaultsEventArgs args)
        {
            var assemblyName = typeof(PaymosReqnrollPlugin).Assembly.GetName().Name;
            if (!string.IsNullOrEmpty(assemblyName)
                && !args.ReqnrollConfiguration.AdditionalStepAssemblies.Contains(assemblyName))
            {
                args.ReqnrollConfiguration.AdditionalStepAssemblies.Add(assemblyName);
            }
        }

        private static void OnCustomizeScenarioDependencies(object? sender, CustomizeScenarioDependenciesEventArgs args)
        {
            RegisterScenarioServices(args.ObjectContainer);
        }

        /// <summary>
        /// Registers isolated Paymos Sandbox scenario services and secret-redacting output helper
        /// inside a scenario <see cref="IObjectContainer"/>.
        /// </summary>
        public static void RegisterScenarioServices(IObjectContainer scenarioContainer)
        {
            ArgumentNullException.ThrowIfNull(scenarioContainer);

            var scenarioContext = new PaymosScenarioContext();
            scenarioContainer.RegisterInstanceAs(scenarioContext);
            scenarioContainer.RegisterInstanceAs<IPaymosScenarioHarness>(scenarioContext);

            var webhookContext = new PaymosWebhookTestContext(scenarioContext);
            scenarioContainer.RegisterInstanceAs(webhookContext);

            // Check local scenarioContainer registration FIRST before walking ancestor containers
            // (Scenario -> Feature -> TestThread -> Global) because ObjectContainer.IsRegistered<T>()
            // only checks the local container. Always bind the wrapper to the current scenario's harness,
            // unwrapping any outer PaymosRedactingOutputHelper bound to a different harness.
            if (scenarioContainer.IsRegistered<IReqnrollOutputHelper>())
            {
                // Resolve via a transient child ObjectContainer so BoDi does not mark IReqnrollOutputHelper
                // as resolved on scenarioContainer before RegisterInstanceAs replaces it with the redacting decorator.
                var probe = new ObjectContainer(scenarioContainer);
                var existing = probe.Resolve<IReqnrollOutputHelper>();
                scenarioContainer.RegisterInstanceAs<IReqnrollOutputHelper>(
                    WrapForHarness(existing, scenarioContext),
                    dispose: false);
            }
            else
            {
                var outputAncestor = FindAncestorWithRegistration<IReqnrollOutputHelper>(scenarioContainer);
                if (outputAncestor is not null)
                {
                    scenarioContainer.RegisterFactoryAs<IReqnrollOutputHelper>(ctx =>
                    {
                        var inner = outputAncestor.Resolve<IReqnrollOutputHelper>();
                        var harness = ctx.Resolve<IPaymosScenarioHarness>();
                        return WrapForHarness(inner, harness);
                    });
                }
            }
        }

        private static PaymosRedactingOutputHelper WrapForHarness(IReqnrollOutputHelper inner, IPaymosScenarioHarness harness)
        {
            if (inner is PaymosRedactingOutputHelper existing)
            {
                if (ReferenceEquals(existing.Harness, harness))
                {
                    return existing;
                }

                return new PaymosRedactingOutputHelper(existing.Inner, harness);
            }

            return new PaymosRedactingOutputHelper(inner, harness);
        }

        private static IObjectContainer? FindAncestorWithRegistration<T>(IObjectContainer container)
        {
            var cursor = (container as ObjectContainer)?.BaseContainer;
            while (cursor is not null)
            {
                if (cursor.IsRegistered<T>())
                {
                    return cursor;
                }

                cursor = (cursor as ObjectContainer)?.BaseContainer;
            }

            return null;
        }
    }
}
