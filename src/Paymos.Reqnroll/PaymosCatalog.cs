using System;
using System.Collections.Generic;
using System.Collections.ObjectModel;
using System.Globalization;

namespace Paymos.Reqnroll
{
    /// <summary>
    /// Canonical Paymos Merchant API v1 constants, supported assets, networks, signed chain IDs,
    /// 45 ISO 4217 fiat currencies, 9 invoice lifecycle statuses, exact domain transition rules,
    /// 18 webhook event types, and minor-unit formatters.
    /// </summary>
    public static class PaymosCatalog
    {
        /// <summary>Current <c>Paymos.Reqnroll</c> package version.</summary>
        public const string PluginVersion = "1.0.0";

        /// <summary>Canonical HTTP <c>User-Agent</c> header prefix for Paymos requests.</summary>
        public const string UserAgent = "paymos-reqnroll/" + PluginVersion;

        /// <summary>
        /// Single shared Paymos Merchant API v1 origin for both Production (<c>pk_live_*</c>/<c>rk_live_*</c>)
        /// and Sandbox (<c>pk_test_*</c>/<c>rk_test_*</c>).
        /// </summary>
        public const string ApiBaseUrl = "https://api.paymos.io";

        /// <summary>Primary Hosted Checkout URL prefix (<c>https://checkout.paymos.io/invoice/{id}</c>).</summary>
        public const string CheckoutInvoicePrefix = "https://checkout.paymos.io/invoice/";

        /// <summary>Short Hosted Checkout URL prefix (<c>https://pay.paymos.io/i/{id}</c>).</summary>
        public const string PayInvoicePrefix = "https://pay.paymos.io/i/";

        /// <summary>HTTP authorization header name.</summary>
        public const string AuthorizationHeader = "Authorization";

        /// <summary>Canonical Paymos HMAC request signing scheme.</summary>
        public const string AuthorizationScheme = "HMAC-SHA256";

        /// <summary>Canonical Paymos HMAC authorization header prefix including trailing space.</summary>
        public const string AuthorizationSchemePrefix = "HMAC-SHA256 ";

        /// <summary>Canonical Paymos request timestamp header name.</summary>
        public const string RequestTimestampHeader = "X-Request-Timestamp";

        /// <summary>Canonical Paymos webhook signature header name.</summary>
        public const string WebhookSignatureHeader = "X-Webhook-Signature";

        /// <summary>RFC 9457 Problem Details media type.</summary>
        public const string ProblemContentType = "application/problem+json; charset=utf-8";

        /// <summary>Official Paymos error code reference documentation URL.</summary>
        public const string ErrorCodesDocsUrl = "https://paymos.io/docs/errors/codes";

        /// <summary>RFC 9457 Problem Details type URI prefix.</summary>
        public const string ProblemTypePrefix = ErrorCodesDocsUrl + "#";

        /// <summary>Default maximum webhook payload body size in bytes (1 MiB).</summary>
        public const int DefaultMaxWebhookBodyBytes = 1024 * 1024;

        /// <summary>Default webhook replay tolerance window in seconds (5 minutes).</summary>
        public const int DefaultWebhookToleranceSeconds = 300;

        /// <summary>Minimum allowed webhook replay tolerance in seconds.</summary>
        public const int MinWebhookToleranceSeconds = 0;

        /// <summary>Maximum allowed webhook replay tolerance in seconds (24 hours).</summary>
        public const int MaxWebhookToleranceSeconds = 86_400;

        /// <summary>Maximum valid Unix timestamp in seconds (12 decimal digits).</summary>
        public const long MaxUnixTimestamp = 999_999_999_999L;

        /// <summary>Standard incoming processing fee percent for settled transfers (1.0).</summary>
        public const decimal StandardProcessingFeePercent = 1.0m;

        /// <summary>Reduced incoming processing fee percent available on request for high-volume merchants (0.3).</summary>
        public const decimal EnterpriseRequestProcessingFeePercent = 0.3m;

        /// <summary>Paymos withdrawal commission percent (zero Paymos commission; only subsidised network fees apply).</summary>
        public const decimal WithdrawalCommissionPercent = 0.0m;

        /// <summary>Allowlisted Hosted Checkout hostnames.</summary>
        public static IReadOnlyList<string> CheckoutHosts { get; } = Array.AsReadOnly(new[]
        {
            "checkout.paymos.io",
            "pay.paymos.io",
        });

        /// <summary>Strict 8-field wire allowlist for <c>POST /v1/invoices</c>.</summary>
        public static IReadOnlySet<string> InvoiceCreateAllowedFields { get; } = new HashSet<string>(StringComparer.Ordinal)
        {
            "project_id",
            "amount",
            "currency",
            "external_order_id",
            "network",
            "customer_fee_percent",
            "client_id",
            "products",
        };

        /// <summary>Strict 2-field wire allowlist for <c>POST /v1/payment-channels</c>.</summary>
        public static IReadOnlySet<string> PaymentChannelCreateAllowedFields { get; } = new HashSet<string>(StringComparer.Ordinal)
        {
            "project_id",
            "external_id",
        };

        /// <summary>Strict 3-field wire allowlist for <c>POST /v1/refunds</c>.</summary>
        public static IReadOnlySet<string> RefundCreateAllowedFields { get; } = new HashSet<string>(StringComparer.Ordinal)
        {
            "invoice_id",
            "mode",
            "external_order_id",
        };

        /// <summary>Supported server-calculated refund modes for <c>POST /v1/refunds</c>.</summary>
        public static IReadOnlyList<string> RefundModes { get; } = Array.AsReadOnly(new[]
        {
            "full",
            "overpayment",
        });

        /// <summary>
        /// The 4 supported stablecoins (2 invoice decimal places).
        /// Strictly separated from gold-backed <c>XAUT</c>.
        /// </summary>
        public static IReadOnlyList<string> Stablecoins { get; } = Array.AsReadOnly(new[]
        {
            "USDT",
            "USDC",
            "USD1",
            "DAI",
        });

        /// <summary>
        /// The 1 supported gold-backed asset (<c>XAUT</c>, 6 invoice decimal places).
        /// Never classified as a stablecoin.
        /// </summary>
        public static IReadOnlyList<string> GoldBackedAssets { get; } = Array.AsReadOnly(new[]
        {
            "XAUT",
        });

        /// <summary>All 5 supported crypto assets (4 stablecoins and gold-backed <c>XAUT</c>).</summary>
        public static IReadOnlyList<string> CryptoCurrencies { get; } = Array.AsReadOnly(new[]
        {
            "USDT",
            "USDC",
            "USD1",
            "DAI",
            "XAUT",
        });

        /// <summary>Invoice decimal places for the 5 supported crypto assets.</summary>
        public static IReadOnlyDictionary<string, int> CryptoMinorUnits { get; } =
            new ReadOnlyDictionary<string, int>(new Dictionary<string, int>(StringComparer.Ordinal)
            {
                ["USDT"] = 2,
                ["USDC"] = 2,
                ["USD1"] = 2,
                ["DAI"] = 2,
                ["XAUT"] = 6,
            });

        /// <summary>
        /// Exact 45 ISO 4217 fiat invoicing currencies mapped to minor units:
        /// 4 zero-decimal (<c>CLP</c>, <c>JPY</c>, <c>KRW</c>, <c>VND</c>),
        /// 2 three-decimal (<c>BHD</c>, <c>KWD</c>), and 39 two-decimal currencies.
        /// </summary>
        public static IReadOnlyDictionary<string, int> FiatMinorUnits { get; } =
            new ReadOnlyDictionary<string, int>(new Dictionary<string, int>(StringComparer.Ordinal)
            {
                // 0 decimals (4)
                ["CLP"] = 0,
                ["JPY"] = 0,
                ["KRW"] = 0,
                ["VND"] = 0,
                // 3 decimals (2)
                ["BHD"] = 3,
                ["KWD"] = 3,
                // 2 decimals (39)
                ["USD"] = 2,
                ["EUR"] = 2,
                ["GBP"] = 2,
                ["CHF"] = 2,
                ["CAD"] = 2,
                ["AUD"] = 2,
                ["NZD"] = 2,
                ["PLN"] = 2,
                ["CZK"] = 2,
                ["DKK"] = 2,
                ["SEK"] = 2,
                ["NOK"] = 2,
                ["HUF"] = 2,
                ["RUB"] = 2,
                ["UAH"] = 2,
                ["GEL"] = 2,
                ["CNY"] = 2,
                ["HKD"] = 2,
                ["INR"] = 2,
                ["IDR"] = 2,
                ["MYR"] = 2,
                ["PHP"] = 2,
                ["THB"] = 2,
                ["PKR"] = 2,
                ["SGD"] = 2,
                ["BRL"] = 2,
                ["MXN"] = 2,
                ["ARS"] = 2,
                ["TRY"] = 2,
                ["AED"] = 2,
                ["ILS"] = 2,
                ["NGN"] = 2,
                ["ZAR"] = 2,
                ["BDT"] = 2,
                ["BMD"] = 2,
                ["LKR"] = 2,
                ["MMK"] = 2,
                ["SAR"] = 2,
                ["TWD"] = 2,
            });

        /// <summary>The 45 supported ISO 4217 fiat invoicing currency codes.</summary>
        public static IReadOnlyList<string> FiatCurrencies { get; } = Array.AsReadOnly(BuildFiatCurrencyArray());

        /// <summary>All 50 supported invoice currencies (45 ISO 4217 fiats + 5 crypto assets) mapped to minor units.</summary>
        public static IReadOnlyDictionary<string, int> SupportedCurrencyMinorUnits { get; } =
            new ReadOnlyDictionary<string, int>(BuildAllCurrencyMinorUnits());

        /// <summary>All 50 supported invoice currency codes.</summary>
        public static IReadOnlyList<string> SupportedCurrencies { get; } = Array.AsReadOnly(BuildAllCurrencyArray());

        /// <summary>All 13 supported mainnet invoice deposit networks.</summary>
        public static IReadOnlyList<string> DepositNetworks { get; } = Array.AsReadOnly(new[]
        {
            "TRC20",
            "ERC20",
            "BEP20",
            "POLYGON",
            "ARBITRUM",
            "OPTIMISM",
            "BASE",
            "TON",
            "AVAX",
            "SOL",
            "NEAR",
            "SUI",
            "PLASMA",
        });

        /// <summary>
        /// The 11 supported mainnet withdrawal and Payment Channel networks.
        /// <c>NEAR</c> and <c>SUI</c> are deposit-only.
        /// </summary>
        public static IReadOnlyList<string> WithdrawalNetworks { get; } = Array.AsReadOnly(new[]
        {
            "TRC20",
            "ERC20",
            "BEP20",
            "POLYGON",
            "ARBITRUM",
            "OPTIMISM",
            "BASE",
            "TON",
            "AVAX",
            "SOL",
            "PLASMA",
        });

        /// <summary>The 11 supported mainnet Payment Channel networks (identical to <see cref="WithdrawalNetworks"/>).</summary>
        public static IReadOnlyList<string> PaymentChannelNetworks => WithdrawalNetworks;

        /// <summary>The 2 deposit-only networks (<c>NEAR</c> and <c>SUI</c>) that cannot be used for withdrawals or Payment Channels.</summary>
        public static IReadOnlyList<string> DepositOnlyNetworks { get; } = Array.AsReadOnly(new[]
        {
            "NEAR",
            "SUI",
        });

        /// <summary>
        /// Exact signed <c>chain_id</c> map matching Paymos <c>Network.cs</c>
        /// (including negative non-EVM IDs <c>TON = -239</c>, <c>TON_TESTNET = -3</c>,
        /// <c>SOL = -2</c>, <c>NEAR = -15</c>, <c>SUI = -21</c>, plus EVM and Tron chain IDs).
        /// </summary>
        public static IReadOnlyDictionary<string, long> NetworkChainIds { get; } =
            new ReadOnlyDictionary<string, long>(new Dictionary<string, long>(StringComparer.Ordinal)
            {
                ["TRC20"] = 728126428L,
                ["ERC20"] = 1L,
                ["BEP20"] = 56L,
                ["POLYGON"] = 137L,
                ["ARBITRUM"] = 42161L,
                ["OPTIMISM"] = 10L,
                ["BASE"] = 8453L,
                ["TON"] = -239L,
                ["TON_TESTNET"] = -3L,
                ["AVAX"] = 43114L,
                ["SOL"] = -2L,
                ["NEAR"] = -15L,
                ["SUI"] = -21L,
                ["PLASMA"] = 9745L,
            });

        /// <summary>Block explorer transaction base URLs per mainnet deposit network.</summary>
        public static IReadOnlyDictionary<string, string> NetworkExplorerTxUrls { get; } =
            new ReadOnlyDictionary<string, string>(new Dictionary<string, string>(StringComparer.Ordinal)
            {
                ["TRC20"] = "https://tronscan.org/#/transaction/",
                ["ERC20"] = "https://etherscan.io/tx/",
                ["BEP20"] = "https://bscscan.com/tx/",
                ["POLYGON"] = "https://polygonscan.com/tx/",
                ["ARBITRUM"] = "https://arbiscan.io/tx/",
                ["OPTIMISM"] = "https://optimistic.etherscan.io/tx/",
                ["BASE"] = "https://basescan.org/tx/",
                ["TON"] = "https://tonviewer.com/transaction/",
                ["AVAX"] = "https://snowtrace.io/tx/",
                ["SOL"] = "https://solscan.io/tx/",
                ["NEAR"] = "https://nearblocks.io/txns/",
                ["SUI"] = "https://suiscan.xyz/mainnet/tx/",
                ["PLASMA"] = "https://plasmascan.to/tx/",
            });

        private static readonly IReadOnlyList<string> TokensUsdtOnly = Array.AsReadOnly(new[] { "USDT" });
        private static readonly IReadOnlyList<string> TokensUsdcOnly = Array.AsReadOnly(new[] { "USDC" });
        private static readonly IReadOnlyList<string> TokensUsdtUsdc = Array.AsReadOnly(new[] { "USDT", "USDC" });
        private static readonly IReadOnlyList<string> TokensSolMainnet = Array.AsReadOnly(new[] { "USDT", "USDC", "USD1" });
        private static readonly IReadOnlyList<string> TokensErc20Mainnet = Array.AsReadOnly(new[] { "USDT", "USDC", "USD1", "DAI", "XAUT" });

        /// <summary>Canonical mainnet token acceptance matrix: network code to accepted asset symbols.</summary>
        public static IReadOnlyDictionary<string, IReadOnlyList<string>> MainnetNetworkTokens { get; } =
            new ReadOnlyDictionary<string, IReadOnlyList<string>>(new Dictionary<string, IReadOnlyList<string>>(StringComparer.Ordinal)
            {
                ["TRC20"] = TokensUsdtOnly,
                ["ERC20"] = TokensErc20Mainnet,
                ["BEP20"] = TokensUsdtUsdc,
                ["POLYGON"] = TokensUsdtUsdc,
                ["ARBITRUM"] = TokensUsdtUsdc,
                ["OPTIMISM"] = TokensUsdtUsdc,
                ["BASE"] = TokensUsdcOnly,
                ["TON"] = TokensUsdtOnly,
                ["AVAX"] = TokensUsdtUsdc,
                ["SOL"] = TokensSolMainnet,
                ["NEAR"] = TokensUsdtUsdc,
                ["SUI"] = TokensUsdcOnly,
                ["PLASMA"] = TokensUsdtOnly,
            });

        /// <summary>Canonical mainnet token contract addresses keyed by <c>"{SYMBOL}:{NETWORK}"</c>.</summary>
        public static IReadOnlyDictionary<string, string> MainnetTokenContracts { get; } =
            new ReadOnlyDictionary<string, string>(new Dictionary<string, string>(StringComparer.Ordinal)
            {
                ["USDT:TRC20"] = "TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t",
                ["USDT:BEP20"] = "0x55d398326f99059fF775485246999027B3197955",
                ["USDT:ERC20"] = "0xdAC17F958D2ee523a2206206994597C13D831ec7",
                ["USDT:POLYGON"] = "0xc2132D05D31c914a87C6611C10748AEb04B58e8F",
                ["USDT:ARBITRUM"] = "0xFd086bC7CD5C481DCC9C85ebE478A1C0b69FCbb9",
                ["USDT:OPTIMISM"] = "0x94b008aA00579c1307B0EF2c499aD98a8ce58e58",
                ["USDT:TON"] = "0:b113a994b5024a16719f69139328eb759596c38a25f59028b146fecdc3621dfe",
                ["USDT:AVAX"] = "0x9702230a8ea53601f5cd2dc00fdbc13d4df4a8c7",
                ["USDT:SOL"] = "Es9vMFrzaCERmJfrF4H2FYD4KCoNkY11McCe8BenwNYB",
                ["USDT:NEAR"] = "usdt.tether-token.near",
                ["USDT:PLASMA"] = "0xb8ce59fc3717ada4c02eadf9682a9e934f625ebb",
                ["USDC:ERC20"] = "0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48",
                ["USDC:BASE"] = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
                ["USDC:ARBITRUM"] = "0xaf88d065e77c8cC2239327C5EDb3A432268e5831",
                ["USDC:OPTIMISM"] = "0x0b2C639c533813f4Aa9D7837CAf62653d097Ff85",
                ["USDC:POLYGON"] = "0x3c499c542cEF5E3811e1192ce70d8cC03d5c3359",
                ["USDC:BEP20"] = "0x8AC76a51cc950d9822D68b83fE1Ad97B32Cd580d",
                ["USDC:AVAX"] = "0xb97ef9ef8734c71904d8002f8b6bc66dd9c48a6e",
                ["USDC:SOL"] = "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v",
                ["USDC:NEAR"] = "17208628f84f5d6ad33f0da3bbbeb27ffcb398eac501a31bd6ad2011e36133a1",
                ["USDC:SUI"] = "0xdba34672e30cb065b1f93e3ab55318768fd6fef66c15942c9f7cb846e2f900e7::usdc::USDC",
                ["USD1:ERC20"] = "0x8d0d000ee44948fc98c9b98a4fa4921476f08b0d",
                ["USD1:SOL"] = "USD1ttGY1N17NEEHLmELoaybftRBUSErhqYiQzvEmuB",
                ["DAI:ERC20"] = "0x6B175474E89094C44Da98b954EedeAC495271d0F",
                ["XAUT:ERC20"] = "0x68749665ff8d2d112fa859aa293f07a622782f38",
            });

        /// <summary>Canonical on-chain token decimals keyed by <c>"{SYMBOL}:{NETWORK}"</c>.</summary>
        public static IReadOnlyDictionary<string, int> MainnetTokenDecimals { get; } =
            new ReadOnlyDictionary<string, int>(new Dictionary<string, int>(StringComparer.Ordinal)
            {
                ["USDT:TRC20"] = 6,
                ["USDT:BEP20"] = 18,
                ["USDT:ERC20"] = 6,
                ["USDT:POLYGON"] = 6,
                ["USDT:ARBITRUM"] = 6,
                ["USDT:OPTIMISM"] = 6,
                ["USDT:TON"] = 6,
                ["USDT:AVAX"] = 6,
                ["USDT:SOL"] = 6,
                ["USDT:NEAR"] = 6,
                ["USDT:PLASMA"] = 6,
                ["USDC:ERC20"] = 6,
                ["USDC:BASE"] = 6,
                ["USDC:ARBITRUM"] = 6,
                ["USDC:OPTIMISM"] = 6,
                ["USDC:POLYGON"] = 6,
                ["USDC:BEP20"] = 18,
                ["USDC:AVAX"] = 6,
                ["USDC:SOL"] = 6,
                ["USDC:NEAR"] = 6,
                ["USDC:SUI"] = 6,
                ["USD1:ERC20"] = 18,
                ["USD1:SOL"] = 6,
                ["DAI:ERC20"] = 18,
                ["XAUT:ERC20"] = 6,
            });

        /// <summary>All 9 canonical Paymos wire <c>InvoiceStatus</c> values.</summary>
        public static IReadOnlyList<string> InvoiceStatuses { get; } = Array.AsReadOnly(new[]
        {
            "awaiting_client",
            "awaiting_payment",
            "confirming",
            "underpaid_waiting",
            "paid",
            "paid_over",
            "underpaid",
            "expired",
            "cancelled",
        });

        /// <summary>The 4 non-terminal (open) invoice statuses.</summary>
        public static IReadOnlyList<string> OpenInvoiceStatuses { get; } = Array.AsReadOnly(new[]
        {
            "awaiting_client",
            "awaiting_payment",
            "confirming",
            "underpaid_waiting",
        });

        /// <summary>The 2 settled terminal invoice statuses (<c>paid</c> and <c>paid_over</c>).</summary>
        public static IReadOnlyList<string> SettledInvoiceStatuses { get; } = Array.AsReadOnly(new[]
        {
            "paid",
            "paid_over",
        });

        /// <summary>The 3 failed terminal invoice statuses (<c>underpaid</c>, <c>expired</c>, <c>cancelled</c>).</summary>
        public static IReadOnlyList<string> FailedInvoiceStatuses { get; } = Array.AsReadOnly(new[]
        {
            "underpaid",
            "expired",
            "cancelled",
        });

        /// <summary>The 5 terminal invoice statuses.</summary>
        public static IReadOnlyList<string> TerminalInvoiceStatuses { get; } = Array.AsReadOnly(new[]
        {
            "paid",
            "paid_over",
            "underpaid",
            "expired",
            "cancelled",
        });

        /// <summary>
        /// Terminal invoice statuses that can accept the monotonic write-once <c>paid_late_at</c> marker
        /// while preserving their terminal <c>status</c> unchanged (matching <c>Invoice.MarkPaidLate</c>).
        /// </summary>
        public static IReadOnlyList<string> LatePaymentAllowedStatuses { get; } = Array.AsReadOnly(new[]
        {
            "expired",
            "underpaid",
            "cancelled",
        });

        /// <summary>All 7 canonical withdrawal/refund lifecycle statuses.</summary>
        public static IReadOnlyList<string> WithdrawalStatuses { get; } = Array.AsReadOnly(new[]
        {
            "created",
            "pending_review",
            "signed",
            "cancelling",
            "completed",
            "failed",
            "cancelled",
        });

        /// <summary>All 3 canonical Payment Channel statuses.</summary>
        public static IReadOnlyList<string> PaymentChannelStatuses { get; } = Array.AsReadOnly(new[]
        {
            "active",
            "blocked",
            "provisioning",
        });

        /// <summary>All 3 canonical Payment Channel deposit statuses.</summary>
        public static IReadOnlyList<string> PaymentChannelDepositStatuses { get; } = Array.AsReadOnly(new[]
        {
            "confirming",
            "reorged",
            "confirmed",
        });

        /// <summary>The 9 canonical invoice webhook event types.</summary>
        public static IReadOnlyList<string> InvoiceWebhookEvents { get; } = Array.AsReadOnly(new[]
        {
            "invoice.awaiting_payment",
            "invoice.confirming",
            "invoice.underpaid_waiting",
            "invoice.paid",
            "invoice.paid_over",
            "invoice.underpaid",
            "invoice.expired",
            "invoice.cancelled",
            "invoice.paid_late",
        });

        /// <summary>The 3 canonical Payment Channel deposit webhook event types.</summary>
        public static IReadOnlyList<string> PaymentChannelWebhookEvents { get; } = Array.AsReadOnly(new[]
        {
            "payment_channel.deposit.confirming",
            "payment_channel.deposit.confirmed",
            "payment_channel.deposit.reorged",
        });

        /// <summary>
        /// The 6 canonical withdrawal webhook event types.
        /// Server-calculated invoice refunds deliver through these <c>withdrawal.*</c> events with <c>type="refund"</c>.
        /// </summary>
        public static IReadOnlyList<string> WithdrawalWebhookEvents { get; } = Array.AsReadOnly(new[]
        {
            "withdrawal.created",
            "withdrawal.processing",
            "withdrawal.completed",
            "withdrawal.failed",
            "withdrawal.cancelled",
            "withdrawal.completion_rewound",
        });

        /// <summary>All 18 canonical Paymos webhook event types.</summary>
        public static IReadOnlyList<string> WebhookEvents { get; } = Array.AsReadOnly(BuildAllWebhookEvents());

        /// <summary>Canonical contract HTTP error categories mapped by HTTP status code.</summary>
        public static IReadOnlyDictionary<int, string> HttpErrorCategories { get; } =
            new ReadOnlyDictionary<int, string>(new Dictionary<int, string>
            {
                [400] = "validation",
                [401] = "authentication",
                [403] = "permission",
                [404] = "not_found",
                [409] = "conflict",
                [410] = "gone",
                [429] = "rate_limit",
                [500] = "server",
                [503] = "unavailable",
            });

        /// <summary>Safe default RFC 9457 titles mapped by HTTP status code.</summary>
        public static IReadOnlyDictionary<int, string> HttpStatusTitles { get; } =
            new ReadOnlyDictionary<int, string>(new Dictionary<int, string>
            {
                [400] = "Bad Request",
                [401] = "Unauthorized",
                [403] = "Forbidden",
                [404] = "Not Found",
                [405] = "Method Not Allowed",
                [409] = "Conflict",
                [410] = "Gone",
                [413] = "Payload Too Large",
                [415] = "Unsupported Media Type",
                [422] = "Unprocessable Content",
                [429] = "Too Many Requests",
                [500] = "Internal Server Error",
                [502] = "Bad Gateway",
                [503] = "Service Unavailable",
                [504] = "Gateway Timeout",
            });

        private static readonly HashSet<string> StablecoinSet = new HashSet<string>(Stablecoins, StringComparer.Ordinal);
        private static readonly HashSet<string> GoldBackedSet = new HashSet<string>(GoldBackedAssets, StringComparer.Ordinal);
        private static readonly HashSet<string> CryptoSet = new HashSet<string>(CryptoCurrencies, StringComparer.Ordinal);
        private static readonly HashSet<string> DepositNetworkSet = new HashSet<string>(DepositNetworks, StringComparer.Ordinal);
        private static readonly HashSet<string> WithdrawalNetworkSet = new HashSet<string>(WithdrawalNetworks, StringComparer.Ordinal);
        private static readonly HashSet<string> DepositOnlyNetworkSet = new HashSet<string>(DepositOnlyNetworks, StringComparer.Ordinal);
        private static readonly HashSet<string> InvoiceStatusSet = new HashSet<string>(InvoiceStatuses, StringComparer.Ordinal);
        private static readonly HashSet<string> TerminalInvoiceStatusSet = new HashSet<string>(TerminalInvoiceStatuses, StringComparer.Ordinal);
        private static readonly HashSet<string> SettledInvoiceStatusSet = new HashSet<string>(SettledInvoiceStatuses, StringComparer.Ordinal);
        private static readonly HashSet<string> LatePaymentAllowedStatusSet = new HashSet<string>(LatePaymentAllowedStatuses, StringComparer.Ordinal);
        private static readonly HashSet<string> WebhookEventSet = new HashSet<string>(WebhookEvents, StringComparer.Ordinal);

        // Exact Invoice.cs domain transition table:
        // - awaiting_client -> awaiting_payment | expired | cancelled (never directly to paid/confirming)
        // - awaiting_payment | confirming | underpaid_waiting -> open payment progression or paid | paid_over | underpaid | expired (never cancelled)
        // - terminal statuses -> idempotent self-transition only
        private static readonly Dictionary<string, HashSet<string>> AllowedInvoiceTransitions =
            new Dictionary<string, HashSet<string>>(StringComparer.Ordinal)
            {
                ["awaiting_client"] = new HashSet<string>(StringComparer.Ordinal)
                    { "awaiting_client", "awaiting_payment", "expired", "cancelled" },
                ["awaiting_payment"] = new HashSet<string>(StringComparer.Ordinal)
                    { "awaiting_payment", "confirming", "underpaid_waiting", "paid", "paid_over", "underpaid", "expired" },
                ["confirming"] = new HashSet<string>(StringComparer.Ordinal)
                    { "awaiting_payment", "confirming", "underpaid_waiting", "paid", "paid_over", "underpaid", "expired" },
                ["underpaid_waiting"] = new HashSet<string>(StringComparer.Ordinal)
                    { "awaiting_payment", "underpaid_waiting", "confirming", "paid", "paid_over", "underpaid", "expired" },
                ["paid"] = new HashSet<string>(StringComparer.Ordinal) { "paid" },
                ["paid_over"] = new HashSet<string>(StringComparer.Ordinal) { "paid_over" },
                ["underpaid"] = new HashSet<string>(StringComparer.Ordinal) { "underpaid" },
                ["expired"] = new HashSet<string>(StringComparer.Ordinal) { "expired" },
                ["cancelled"] = new HashSet<string>(StringComparer.Ordinal) { "cancelled" },
            };

        /// <summary>Returns <see langword="true"/> iff <paramref name="currency"/> is one of the 4 Paymos stablecoins (never <c>XAUT</c>).</summary>
        public static bool IsStablecoin(string? currency) =>
            currency is not null && StablecoinSet.Contains(currency);

        /// <summary>Returns <see langword="true"/> iff <paramref name="currency"/> is Paymos's gold-backed asset (<c>XAUT</c>).</summary>
        public static bool IsGoldBackedAsset(string? currency) =>
            currency is not null && GoldBackedSet.Contains(currency);

        /// <summary>Returns <see langword="true"/> iff <paramref name="currency"/> is one of the 5 supported crypto assets.</summary>
        public static bool IsCryptoCurrency(string? currency) =>
            currency is not null && CryptoSet.Contains(currency);

        /// <summary>Returns <see langword="true"/> iff <paramref name="currency"/> is one of the 45 supported ISO 4217 fiat codes.</summary>
        public static bool IsFiatCurrency(string? currency) =>
            currency is not null && FiatMinorUnits.ContainsKey(currency);

        /// <summary>Returns <see langword="true"/> iff <paramref name="currency"/> is in the 50-currency invoicing allowlist.</summary>
        public static bool IsSupportedCurrency(string? currency) =>
            currency is not null && SupportedCurrencyMinorUnits.ContainsKey(currency);

        /// <summary>Returns the exact invoice minor-unit decimal count for <paramref name="currency"/>, or <see langword="null"/> if unsupported.</summary>
        public static int? GetCurrencyMinorUnits(string? currency) =>
            currency is not null && SupportedCurrencyMinorUnits.TryGetValue(currency, out var units)
                ? units
                : null;

        /// <summary>Classifies <paramref name="currency"/> as <c>"stablecoin"</c>, <c>"gold_backed"</c>, <c>"fiat"</c>, or <c>"unknown"</c>.</summary>
        public static string GetAssetKind(string? currency)
        {
            if (IsStablecoin(currency)) return "stablecoin";
            if (IsGoldBackedAsset(currency)) return "gold_backed";
            if (IsFiatCurrency(currency)) return "fiat";
            return "unknown";
        }

        /// <summary>Returns <see langword="true"/> iff <paramref name="network"/> is one of the 13 mainnet deposit networks.</summary>
        public static bool IsDepositNetwork(string? network) =>
            network is not null && DepositNetworkSet.Contains(network);

        /// <summary>Returns <see langword="true"/> iff <paramref name="network"/> is one of the 11 mainnet withdrawal networks (excludes <c>NEAR</c> and <c>SUI</c>).</summary>
        public static bool IsWithdrawalNetwork(string? network) =>
            network is not null && WithdrawalNetworkSet.Contains(network);

        /// <summary>Returns <see langword="true"/> iff <paramref name="network"/> is one of the 11 mainnet Payment Channel networks.</summary>
        public static bool IsPaymentChannelNetwork(string? network) =>
            IsWithdrawalNetwork(network);

        /// <summary>Returns <see langword="true"/> iff <paramref name="network"/> is deposit-only (<c>NEAR</c> or <c>SUI</c>).</summary>
        public static bool IsDepositOnlyNetwork(string? network) =>
            network is not null && DepositOnlyNetworkSet.Contains(network);

        /// <summary>Returns the exact signed <c>chain_id</c> for <paramref name="network"/> (including negative non-EVM IDs), or <see langword="null"/> if unknown.</summary>
        public static long? GetChainId(string? network) =>
            network is not null && NetworkChainIds.TryGetValue(network, out var chainId) ? chainId : null;

        /// <summary>Returns the block explorer transaction URL prefix for <paramref name="network"/>, or <see langword="null"/>.</summary>
        public static string? GetExplorerTxBaseUrl(string? network) =>
            network is not null && NetworkExplorerTxUrls.TryGetValue(network, out var url) ? url : null;

        /// <summary>Returns the list of accepted token symbols on <paramref name="network"/>, or an empty list if unknown.</summary>
        public static IReadOnlyList<string> GetTokensForNetwork(string? network) =>
            network is not null && MainnetNetworkTokens.TryGetValue(network, out var tokens)
                ? tokens
                : Array.Empty<string>();

        /// <summary>Returns <see langword="true"/> iff <paramref name="symbol"/> is accepted on <paramref name="network"/>.</summary>
        public static bool IsAssetSupportedOnNetwork(string? symbol, string? network)
        {
            if (symbol is null || network is null || !MainnetNetworkTokens.TryGetValue(network, out var tokens))
            {
                return false;
            }

            for (var i = 0; i < tokens.Count; i++)
            {
                if (string.Equals(tokens[i], symbol, StringComparison.Ordinal))
                {
                    return true;
                }
            }

            return false;
        }

        /// <summary>Returns mainnet networks that support <paramref name="symbol"/> (filtered to 11 withdrawal/channel rails when <paramref name="withdrawalOnly"/> is <see langword="true"/>).</summary>
        public static IReadOnlyList<string> GetNetworksForCryptoAsset(string symbol, bool withdrawalOnly = false)
        {
            var pool = withdrawalOnly ? WithdrawalNetworks : DepositNetworks;
            var result = new List<string>();
            for (var i = 0; i < pool.Count; i++)
            {
                if (IsAssetSupportedOnNetwork(symbol, pool[i]))
                {
                    result.Add(pool[i]);
                }
            }

            return Array.AsReadOnly(result.ToArray());
        }

        /// <summary>Returns the mainnet token contract address for (<paramref name="symbol"/>, <paramref name="network"/>), or <see langword="null"/>.</summary>
        public static string? GetTokenContractAddress(string? symbol, string? network) =>
            symbol is not null && network is not null && MainnetTokenContracts.TryGetValue(symbol + ":" + network, out var addr)
                ? addr
                : null;

        /// <summary>Returns the mainnet on-chain decimals for (<paramref name="symbol"/>, <paramref name="network"/>), or <see langword="null"/>.</summary>
        public static int? GetTokenOnChainDecimals(string? symbol, string? network) =>
            symbol is not null && network is not null && MainnetTokenDecimals.TryGetValue(symbol + ":" + network, out var dec)
                ? dec
                : null;

        /// <summary>Returns <see langword="true"/> iff <paramref name="status"/> is one of the 9 canonical wire <c>InvoiceStatus</c> values.</summary>
        public static bool IsInvoiceStatus(string? status) =>
            status is not null && InvoiceStatusSet.Contains(status);

        /// <summary>Returns <see langword="true"/> iff <paramref name="status"/> is one of the 5 terminal invoice statuses.</summary>
        public static bool IsTerminalInvoiceStatus(string? status) =>
            status is not null && TerminalInvoiceStatusSet.Contains(status);

        /// <summary>Returns <see langword="true"/> iff <paramref name="status"/> is a settled terminal status (<c>paid</c> or <c>paid_over</c>).</summary>
        public static bool IsSettledInvoiceStatus(string? status) =>
            status is not null && SettledInvoiceStatusSet.Contains(status);

        /// <summary>Returns <see langword="true"/> iff <paramref name="status"/> can accept a monotonic <c>paid_late_at</c> marker when payment terms exist.</summary>
        public static bool CanMarkPaidLate(string? status, bool hasPaymentTerms) =>
            hasPaymentTerms && status is not null && LatePaymentAllowedStatusSet.Contains(status);

        /// <summary>
        /// Enforces the exact <c>Invoice.cs</c> transition table:
        /// <list type="bullet">
        /// <item><description><c>awaiting_client</c> transitions only to <c>awaiting_payment</c>, <c>expired</c>, or <c>cancelled</c>.</description></item>
        /// <item><description><c>awaiting_payment</c>, <c>confirming</c>, and <c>underpaid_waiting</c> never transition to <c>cancelled</c>.</description></item>
        /// <item><description>Terminal statuses (<c>paid</c>, <c>paid_over</c>, <c>underpaid</c>, <c>expired</c>, <c>cancelled</c>) permit only idempotent self-transitions.</description></item>
        /// </list>
        /// </summary>
        public static bool CanTransitionInvoiceStatus(string? fromStatus, string? toStatus)
        {
            if (toStatus is null || !InvoiceStatusSet.Contains(toStatus))
            {
                return false;
            }

            if (string.IsNullOrEmpty(fromStatus))
            {
                return true;
            }

            return AllowedInvoiceTransitions.TryGetValue(fromStatus, out var allowed) && allowed.Contains(toStatus);
        }

        /// <summary>Returns <see langword="true"/> iff <paramref name="eventType"/> is one of the 18 canonical webhook event types.</summary>
        public static bool IsWebhookEvent(string? eventType) =>
            eventType is not null && WebhookEventSet.Contains(eventType);

        /// <summary>Returns the canonical Paymos error category for <paramref name="statusCode"/>, or <see langword="null"/> if unmapped.</summary>
        public static string? GetHttpErrorCategory(int statusCode) =>
            HttpErrorCategories.TryGetValue(statusCode, out var category) ? category : null;

        /// <summary>
        /// Formats a non-negative integer minor-unit count into a canonical exact decimal string at <paramref name="scale"/> (0..18)
        /// without binary floating-point arithmetic.
        /// </summary>
        public static string FormatMinorDecimal(long minorUnits, int scale)
        {
            if (minorUnits < 0)
            {
                throw new PaymosConfigurationException("minorUnits must be non-negative.");
            }

            if (scale is < 0 or > 18)
            {
                throw new PaymosConfigurationException("scale must be between 0 and 18.");
            }

            var digits = minorUnits.ToString(CultureInfo.InvariantCulture);
            if (scale == 0)
            {
                return digits;
            }

            var padded = digits.Length <= scale ? digits.PadLeft(scale + 1, '0') : digits;
            var splitAt = padded.Length - scale;
            return string.Concat(padded.AsSpan(0, splitAt), ".", padded.AsSpan(splitAt));
        }

        /// <summary>Formats a non-negative integer minor-unit count for any of Paymos's 50 supported currencies.</summary>
        public static string FormatMinorAmount(long minorUnits, string currency)
        {
            var scale = GetCurrencyMinorUnits(currency);
            if (!scale.HasValue)
            {
                throw new PaymosConfigurationException(
                    "Unsupported currency: must be one of Paymos's 45 ISO 4217 fiats, 4 stablecoins (USDT, USDC, USD1, DAI), or gold-backed XAUT.");
            }

            return FormatMinorDecimal(minorUnits, scale.Value);
        }

        private static string[] BuildFiatCurrencyArray()
        {
            var list = new List<string>(FiatMinorUnits.Count);
            foreach (var key in FiatMinorUnits.Keys)
            {
                list.Add(key);
            }
            return list.ToArray();
        }

        private static Dictionary<string, int> BuildAllCurrencyMinorUnits()
        {
            var merged = new Dictionary<string, int>(FiatMinorUnits.Count + CryptoMinorUnits.Count, StringComparer.Ordinal);
            foreach (var pair in FiatMinorUnits)
            {
                merged[pair.Key] = pair.Value;
            }
            foreach (var pair in CryptoMinorUnits)
            {
                merged[pair.Key] = pair.Value;
            }
            return merged;
        }

        private static string[] BuildAllCurrencyArray()
        {
            var list = new List<string>(FiatCurrencies.Count + CryptoCurrencies.Count);
            list.AddRange(FiatCurrencies);
            list.AddRange(CryptoCurrencies);
            return list.ToArray();
        }

        private static string[] BuildAllWebhookEvents()
        {
            var list = new List<string>(
                InvoiceWebhookEvents.Count + PaymentChannelWebhookEvents.Count + WithdrawalWebhookEvents.Count);
            list.AddRange(InvoiceWebhookEvents);
            list.AddRange(PaymentChannelWebhookEvents);
            list.AddRange(WithdrawalWebhookEvents);
            return list.ToArray();
        }
    }
}
