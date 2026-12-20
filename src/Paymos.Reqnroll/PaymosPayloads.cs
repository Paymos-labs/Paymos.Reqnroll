using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Text.RegularExpressions;

namespace Paymos.Reqnroll
{
    /// <summary>Canonical Paymos invoice lifecycle status value.</summary>
    [JsonConverter(typeof(PaymosInvoiceStatusJsonConverter))]
    public readonly record struct PaymosInvoiceStatus(string Value)
    {
        /// <summary>Invoice created; waiting for payer to select asset/network.</summary>
        public static readonly PaymosInvoiceStatus AwaitingClient = new PaymosInvoiceStatus("awaiting_client");

        /// <summary>Asset/network locked; waiting for incoming transfer.</summary>
        public static readonly PaymosInvoiceStatus AwaitingPayment = new PaymosInvoiceStatus("awaiting_payment");

        /// <summary>Transfer detected on-chain; waiting for required confirmations.</summary>
        public static readonly PaymosInvoiceStatus Confirming = new PaymosInvoiceStatus("confirming");

        /// <summary>Partial payment received; waiting for remaining balance before deadline.</summary>
        public static readonly PaymosInvoiceStatus UnderpaidWaiting = new PaymosInvoiceStatus("underpaid_waiting");

        /// <summary>Invoice paid in full and settled.</summary>
        public static readonly PaymosInvoiceStatus Paid = new PaymosInvoiceStatus("paid");

        /// <summary>Invoice paid above expected amount and settled.</summary>
        public static readonly PaymosInvoiceStatus PaidOver = new PaymosInvoiceStatus("paid_over");

        /// <summary>Invoice closed with received amount below tolerance.</summary>
        public static readonly PaymosInvoiceStatus Underpaid = new PaymosInvoiceStatus("underpaid");

        /// <summary>Invoice expired without receiving sufficient payment.</summary>
        public static readonly PaymosInvoiceStatus Expired = new PaymosInvoiceStatus("expired");

        /// <summary>Invoice cancelled by merchant.</summary>
        public static readonly PaymosInvoiceStatus Cancelled = new PaymosInvoiceStatus("cancelled");

        /// <inheritdoc />
        public override string ToString() => Value;
    }

    /// <summary>Canonical Paymos withdrawal/refund lifecycle status value.</summary>
    [JsonConverter(typeof(PaymosWithdrawalStatusJsonConverter))]
    public readonly record struct PaymosWithdrawalStatus(string Value)
    {
        /// <summary>Withdrawal created.</summary>
        public static readonly PaymosWithdrawalStatus Created = new PaymosWithdrawalStatus("created");

        /// <summary>Withdrawal pending review.</summary>
        public static readonly PaymosWithdrawalStatus PendingReview = new PaymosWithdrawalStatus("pending_review");

        /// <summary>Withdrawal signed for broadcast.</summary>
        public static readonly PaymosWithdrawalStatus SignatureCreated = new PaymosWithdrawalStatus("signed");

        /// <summary>Withdrawal cancellation in progress.</summary>
        public static readonly PaymosWithdrawalStatus Cancelling = new PaymosWithdrawalStatus("cancelling");

        /// <summary>Withdrawal completed on-chain.</summary>
        public static readonly PaymosWithdrawalStatus Completed = new PaymosWithdrawalStatus("completed");

        /// <summary>Withdrawal failed; full amount and fee returned to available balance.</summary>
        public static readonly PaymosWithdrawalStatus Failed = new PaymosWithdrawalStatus("failed");

        /// <summary>Withdrawal cancelled; full amount and fee returned to available balance.</summary>
        public static readonly PaymosWithdrawalStatus Cancelled = new PaymosWithdrawalStatus("cancelled");

        /// <inheritdoc />
        public override string ToString() => Value;
    }

    /// <summary>Server-calculated refund mode for <c>POST /v1/refunds</c>.</summary>
    [JsonConverter(typeof(PaymosRefundModeJsonConverter))]
    public enum PaymosRefundMode
    {
        /// <summary>Full server-calculated invoice refund.</summary>
        Full,

        /// <summary>Server-calculated overpayment-only refund.</summary>
        Overpayment,
    }

    /// <summary>Lifecycle stages supported by Sandbox Payment Channel deposit simulation.</summary>
    [JsonConverter(typeof(PaymosSimulateDepositStageJsonConverter))]
    public enum PaymosSimulateDepositStage
    {
        /// <summary>Simulated deposit in confirming state.</summary>
        Confirming,

        /// <summary>Simulated deposit reorged.</summary>
        Reorged,

        /// <summary>Simulated deposit confirmed.</summary>
        Confirmed,
    }

    /// <summary>Line item attached to <c>POST /v1/invoices</c> (<c>products[]</c>, 1..50 items).</summary>
    public sealed record PaymosInvoiceProduct
    {
        /// <summary>Display title of the line item (1..200 Unicode scalar values).</summary>
        [JsonPropertyName("title")]
        public required string Title { get; init; }

        /// <summary>Optional description (omitted from wire JSON when <see langword="null"/>; max 2000 Unicode scalar values).</summary>
        [JsonPropertyName("description")]
        [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
        public string? Description { get; init; }

        /// <summary>Positive integer item quantity (<c>1..Int32.MaxValue</c>).</summary>
        [JsonPropertyName("quantity")]
        public required int Quantity { get; init; }

        /// <summary>Non-negative decimal string unit price (up to 18 fractional digits).</summary>
        [JsonPropertyName("unit_amount")]
        public required string UnitAmount { get; init; }
    }

    /// <summary>Strict 8-field request model for <c>POST /v1/invoices</c>.</summary>
    public sealed record PaymosCreateInvoiceRequest
    {
        /// <summary>Target Paymos project ID (<c>prj_*</c>).</summary>
        public required string ProjectId { get; init; }

        /// <summary>Strictly positive decimal amount string formatted within the currency's exact minor units.</summary>
        public required string Amount { get; init; }

        /// <summary>Supported ISO 4217 fiat code (45) or supported crypto asset (4 stablecoins or gold-backed <c>XAUT</c>).</summary>
        public required string Currency { get; init; }

        /// <summary>Merchant order identifier (<c>1..128</c> UTF-16 code units; must not start with <c>wgt_</c>).</summary>
        public required string ExternalOrderId { get; init; }

        /// <summary>Optional deposit network (valid ONLY for crypto-priced invoices; 13 mainnet deposit networks).</summary>
        public string? Network { get; init; }

        /// <summary>Optional payer processing-fee pass-through percentage (<c>0..100</c>).</summary>
        public int? CustomerFeePercent { get; init; }

        /// <summary>Optional customer/client identifier (<c>1..200</c> UTF-16 code units).</summary>
        public string? ClientId { get; init; }

        /// <summary>Optional itemized product list (<c>1..50</c> items).</summary>
        public IReadOnlyList<PaymosInvoiceProduct>? Products { get; init; }
    }

    /// <summary>Order section returned inside <see cref="PaymosInvoice"/>.</summary>
    public sealed record PaymosInvoiceOrder
    {
        /// <summary>Merchant external order identifier.</summary>
        [JsonPropertyName("external_id")]
        public required string ExternalId { get; init; }

        /// <summary>Optional merchant client identifier.</summary>
        [JsonPropertyName("client_id")]
        [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
        public string? ClientId { get; init; }

        /// <summary>Optional hosted widget price identifier.</summary>
        [JsonPropertyName("price_id")]
        [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
        public string? PriceId { get; init; }

        /// <summary>Invoice amount string.</summary>
        [JsonPropertyName("amount")]
        public required string Amount { get; init; }

        /// <summary>Invoice currency code.</summary>
        [JsonPropertyName("currency")]
        public required string Currency { get; init; }

        /// <summary>Optional preselected deposit network.</summary>
        [JsonPropertyName("network")]
        [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
        public string? Network { get; init; }

        /// <summary>Optional product line items (omitted from webhook payloads).</summary>
        [JsonPropertyName("products")]
        [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
        public IReadOnlyList<PaymosInvoiceProduct>? Products { get; init; }
    }

    /// <summary>On-chain transfer record associated with an invoice payment.</summary>
    public sealed record PaymosTransfer
    {
        /// <summary>Blockchain transaction hash.</summary>
        [JsonPropertyName("tx_hash")]
        public required string TxHash { get; init; }

        /// <summary>Transferred amount decimal string.</summary>
        [JsonPropertyName("amount")]
        public required string Amount { get; init; }

        /// <summary>Transfer status.</summary>
        [JsonPropertyName("status")]
        public required string Status { get; init; }

        /// <summary>Creation Unix timestamp in seconds.</summary>
        [JsonPropertyName("created_at")]
        public required long CreatedAt { get; init; }

        /// <summary>Confirmation Unix timestamp in seconds, if confirmed.</summary>
        [JsonPropertyName("confirmed_at")]
        [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
        public long? ConfirmedAt { get; init; }

        /// <summary>Required confirmations for finality.</summary>
        [JsonPropertyName("required_confirmations")]
        [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
        public int? RequiredConfirmations { get; init; }

        /// <summary>Estimated confirmation Unix timestamp in seconds.</summary>
        [JsonPropertyName("estimated_confirmation_at")]
        [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
        public long? EstimatedConfirmationAt { get; init; }

        /// <summary>Optional block explorer URL.</summary>
        [JsonPropertyName("explorer_url")]
        [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
        public string? ExplorerUrl { get; init; }
    }

    /// <summary>Payment details returned once an asset and network are selected for an invoice.</summary>
    public sealed record PaymosInvoicePayment
    {
        /// <summary>Selected crypto currency.</summary>
        [JsonPropertyName("currency")]
        public required string Currency { get; init; }

        /// <summary>Selected mainnet deposit network.</summary>
        [JsonPropertyName("network")]
        public required string Network { get; init; }

        /// <summary>Exact signed network chain identifier (negative for TON/SOL/NEAR/SUI).</summary>
        [JsonPropertyName("chain_id")]
        public long ChainId { get; init; }

        /// <summary>Optional token contract address.</summary>
        [JsonPropertyName("contract_address")]
        [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
        public string? ContractAddress { get; init; }

        /// <summary>Expected payment amount string.</summary>
        [JsonPropertyName("expected")]
        public required string Expected { get; init; }

        /// <summary>Dedicated deterministic deposit address.</summary>
        [JsonPropertyName("address")]
        [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
        public string? Address { get; init; }

        /// <summary>Locked exchange rate string.</summary>
        [JsonPropertyName("exchange_rate")]
        [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
        public string? ExchangeRate { get; init; }

        /// <summary>Total received amount string.</summary>
        [JsonPropertyName("paid")]
        [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
        public string? Paid { get; init; }

        /// <summary>Remaining amount string.</summary>
        [JsonPropertyName("remaining")]
        [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
        public string? Remaining { get; init; }

        /// <summary>Applied processing fee string.</summary>
        [JsonPropertyName("fee")]
        [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
        public string? Fee { get; init; }

        /// <summary>Net credited amount string.</summary>
        [JsonPropertyName("net")]
        [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
        public string? Net { get; init; }

        /// <summary>Associated incoming transfers.</summary>
        [JsonPropertyName("transfers")]
        [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
        public IReadOnlyList<PaymosTransfer>? Transfers { get; init; }
    }

    /// <summary>
    /// Full wire <c>InvoiceStatusContract</c> resource returned by <c>POST /v1/invoices</c>,
    /// <c>GET /v1/invoices/{id}</c>, and invoice webhooks (including <c>completed_at</c> and <c>paid_late_at</c>).
    /// </summary>
    public sealed record PaymosInvoice
    {
        /// <summary>Unique Paymos invoice identifier.</summary>
        [JsonPropertyName("invoice_id")]
        public required string InvoiceId { get; init; }

        /// <summary>Parent project identifier.</summary>
        [JsonPropertyName("project_id")]
        public required string ProjectId { get; init; }

        /// <summary>Canonical invoice lifecycle status.</summary>
        [JsonPropertyName("status")]
        public required PaymosInvoiceStatus Status { get; init; }

        /// <summary>Whether the invoice has reached a terminal state.</summary>
        [JsonPropertyName("is_final")]
        public required bool IsFinal { get; init; }

        /// <summary>Whether the invoice belongs to Sandbox.</summary>
        [JsonPropertyName("is_test")]
        public required bool IsTest { get; init; }

        /// <summary>Validated allowlisted Hosted Checkout URL bound to <see cref="InvoiceId"/>.</summary>
        [JsonPropertyName("payment_url")]
        public required string PaymentUrl { get; init; }

        /// <summary>Order details submitted when creating the invoice.</summary>
        [JsonPropertyName("order")]
        public required PaymosInvoiceOrder Order { get; init; }

        /// <summary>Selected payment details, when present.</summary>
        [JsonPropertyName("payment")]
        [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
        public PaymosInvoicePayment? Payment { get; init; }

        /// <summary>Creation Unix timestamp in seconds.</summary>
        [JsonPropertyName("created_at")]
        public required long CreatedAt { get; init; }

        /// <summary>Last update Unix timestamp in seconds.</summary>
        [JsonPropertyName("updated_at")]
        public required long UpdatedAt { get; init; }

        /// <summary>Optional expiration Unix timestamp in seconds.</summary>
        [JsonPropertyName("expires_at")]
        [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
        public long? ExpiresAt { get; init; }

        /// <summary>Optional completion Unix timestamp in seconds (present on terminal invoices).</summary>
        [JsonPropertyName("completed_at")]
        [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
        public long? CompletedAt { get; init; }

        /// <summary>Optional monotonic late-payment Unix timestamp in seconds (set when <c>invoice.paid_late</c> arrives).</summary>
        [JsonPropertyName("paid_late_at")]
        [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
        public long? PaidLateAt { get; init; }
    }

    /// <summary>Strict 2-field request payload for <c>POST /v1/payment-channels</c> (<c>{project_id, external_id}</c> ONLY).</summary>
    public sealed record PaymosCreatePaymentChannelRequest(string ProjectId, string ExternalId);

    /// <summary>Token configuration exposed on a Payment Channel network (<c>minimum_deposit</c> omitted when provisioning).</summary>
    public sealed record PaymosPaymentChannelToken
    {
        /// <summary>Supported asset symbol.</summary>
        [JsonPropertyName("symbol")]
        public required string Symbol { get; init; }

        /// <summary>Optional minimum deposit string (omitted from wire JSON when <see langword="null"/> or provisioning).</summary>
        [JsonPropertyName("minimum_deposit")]
        [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
        public string? MinimumDeposit { get; init; }
    }

    /// <summary>Provisioned network entry on a Payment Channel (<c>address</c> omitted when <c>status == "provisioning"</c>).</summary>
    public sealed record PaymosPaymentChannelNetwork
    {
        /// <summary>Rail code (one of the 11 Payment Channel networks; never <c>NEAR</c> or <c>SUI</c>).</summary>
        [JsonPropertyName("network")]
        public required string Network { get; init; }

        /// <summary>Provisioning status (<c>"active"</c> or <c>"provisioning"</c>).</summary>
        [JsonPropertyName("status")]
        public required string Status { get; init; }

        /// <summary>Permanent deposit address once active (omitted from wire JSON while <c>"provisioning"</c>).</summary>
        [JsonPropertyName("address")]
        [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
        public string? Address { get; init; }

        /// <summary>Supported tokens on this network rail.</summary>
        [JsonPropertyName("tokens")]
        public required IReadOnlyList<PaymosPaymentChannelToken> Tokens { get; init; }
    }

    /// <summary>Payment Channel wire resource matching <c>PaymentChannelWireContract</c>.</summary>
    public sealed record PaymosPaymentChannel
    {
        /// <summary>Unique Payment Channel identifier (<c>pc_*</c>).</summary>
        [JsonPropertyName("id")]
        public required string Id { get; init; }

        /// <summary>Parent project identifier (<c>prj_*</c>).</summary>
        [JsonPropertyName("project_id")]
        public required string ProjectId { get; init; }

        /// <summary>Merchant customer external identifier.</summary>
        [JsonPropertyName("external_id")]
        public required string ExternalId { get; init; }

        /// <summary>Current channel status (<c>"active"</c>, <c>"blocked"</c>, or <c>"provisioning"</c>).</summary>
        [JsonPropertyName("status")]
        public required string Status { get; init; }

        /// <summary>Whether the channel currently accepts deposits.</summary>
        [JsonPropertyName("is_accepting_payments")]
        public required bool IsAcceptingPayments { get; init; }

        /// <summary>Whether all enabled rails are provisioned.</summary>
        [JsonPropertyName("is_fully_provisioned")]
        public required bool IsFullyProvisioned { get; init; }

        /// <summary>Whether the channel belongs to Sandbox.</summary>
        [JsonPropertyName("is_test")]
        public required bool IsTest { get; init; }

        /// <summary>Numeric applied processing fee percentage (for example <c>1.0</c> or a merchant-negotiated rate).</summary>
        [JsonPropertyName("applied_fee_percent")]
        public required decimal AppliedFeePercent { get; init; }

        /// <summary>Customer fee pass-through percent (<c>0..100</c>).</summary>
        [JsonPropertyName("customer_fee_percent")]
        public required byte CustomerFeePercent { get; init; }

        /// <summary>Provisioned networks and permanent addresses.</summary>
        [JsonPropertyName("networks")]
        public required IReadOnlyList<PaymosPaymentChannelNetwork> Networks { get; init; }

        /// <summary>Creation Unix timestamp in seconds.</summary>
        [JsonPropertyName("created_at")]
        public required long CreatedAt { get; init; }

        /// <summary>Last update Unix timestamp in seconds.</summary>
        [JsonPropertyName("updated_at")]
        public required long UpdatedAt { get; init; }
    }

    /// <summary>Payment Channel deposit wire record matching <c>PaymentChannelDepositWireContract</c>.</summary>
    public sealed record PaymosPaymentChannelDeposit
    {
        /// <summary>Unique deposit identifier (<c>pcd_*</c>).</summary>
        [JsonPropertyName("id")]
        public required string Id { get; init; }

        /// <summary>Parent Payment Channel identifier (<c>pc_*</c>).</summary>
        [JsonPropertyName("payment_channel_id")]
        public required string PaymentChannelId { get; init; }

        /// <summary>Parent project identifier (<c>prj_*</c>).</summary>
        [JsonPropertyName("project_id")]
        public required string ProjectId { get; init; }

        /// <summary>External customer identifier of the Payment Channel.</summary>
        [JsonPropertyName("payment_channel_external_id")]
        public required string PaymentChannelExternalId { get; init; }

        /// <summary>Deposit status (<c>"confirming"</c>, <c>"reorged"</c>, or <c>"confirmed"</c>).</summary>
        [JsonPropertyName("status")]
        public required string Status { get; init; }

        /// <summary>Whether the deposit is final and credited.</summary>
        [JsonPropertyName("is_final")]
        public required bool IsFinal { get; init; }

        /// <summary>Whether the deposit belongs to Sandbox.</summary>
        [JsonPropertyName("is_test")]
        public required bool IsTest { get; init; }

        /// <summary>Deposited crypto currency.</summary>
        [JsonPropertyName("currency")]
        public required string Currency { get; init; }

        /// <summary>Network rail code (one of the 11 Payment Channel networks).</summary>
        [JsonPropertyName("network")]
        public required string Network { get; init; }

        /// <summary>Signed network chain ID.</summary>
        [JsonPropertyName("chain_id")]
        public long ChainId { get; init; }

        /// <summary>Optional token contract address.</summary>
        [JsonPropertyName("contract_address")]
        [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
        public string? ContractAddress { get; init; }

        /// <summary>Gross deposited amount decimal string.</summary>
        [JsonPropertyName("gross")]
        public required string Gross { get; init; }

        /// <summary>Processing fee decimal string.</summary>
        [JsonPropertyName("fee")]
        public required string Fee { get; init; }

        /// <summary>Net credited amount decimal string.</summary>
        [JsonPropertyName("net")]
        public required string Net { get; init; }

        /// <summary>Numeric applied fee percentage.</summary>
        [JsonPropertyName("applied_fee_percent")]
        public decimal AppliedFeePercent { get; init; } = PaymosCatalog.StandardProcessingFeePercent;

        /// <summary>Customer fee pass-through percent.</summary>
        [JsonPropertyName("customer_fee_percent")]
        public byte CustomerFeePercent { get; init; }

        /// <summary>Transaction hash.</summary>
        [JsonPropertyName("tx_hash")]
        public required string TxHash { get; init; }

        /// <summary>Transfer identifier.</summary>
        [JsonPropertyName("transfer_id")]
        public required string TransferId { get; init; }

        /// <summary>Optional sender address.</summary>
        [JsonPropertyName("source_address")]
        [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
        public string? SourceAddress { get; init; }

        /// <summary>Channel destination address.</summary>
        [JsonPropertyName("destination_address")]
        public required string DestinationAddress { get; init; }

        /// <summary>Block height.</summary>
        [JsonPropertyName("block_height")]
        public long BlockHeight { get; init; }

        /// <summary>Optional block explorer URL.</summary>
        [JsonPropertyName("explorer_url")]
        [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
        public string? ExplorerUrl { get; init; }

        /// <summary>Creation Unix timestamp in seconds.</summary>
        [JsonPropertyName("created_at")]
        public required long CreatedAt { get; init; }

        /// <summary>Last update Unix timestamp in seconds.</summary>
        [JsonPropertyName("updated_at")]
        public required long UpdatedAt { get; init; }

        /// <summary>Optional block timestamp (Unix seconds) when the transfer was first included on-chain.</summary>
        [JsonPropertyName("first_included_block_timestamp")]
        [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
        public long? FirstIncludedBlockTimestamp { get; init; }

        /// <summary>Optional confirmation Unix timestamp in seconds.</summary>
        [JsonPropertyName("confirmed_at")]
        [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
        public long? ConfirmedAt { get; init; }
    }

    /// <summary>Strict 3-field server-calculated refund request for <c>POST /v1/refunds</c> (<c>external_order_id</c> 1..200 UTF-16, no <c>wgt_</c> ban).</summary>
    public sealed record PaymosCreateRefundRequest(
        string InvoiceId,
        PaymosRefundMode Mode,
        string ExternalOrderId);

    /// <summary>Refund resource returned by <c>/v1/refunds</c> and <c>withdrawal.*</c> webhooks with <c>type="refund"</c>.</summary>
    public sealed record PaymosRefund
    {
        /// <summary>Wire record type (<c>refund</c>).</summary>
        [JsonPropertyName("type")]
        public string Type { get; init; } = "refund";

        /// <summary>Parent project identifier.</summary>
        [JsonPropertyName("project_id")]
        public required string ProjectId { get; init; }

        /// <summary>Underlying withdrawal identifier for this refund (<c>wdr_*</c>).</summary>
        [JsonPropertyName("withdrawal_id")]
        public required string WithdrawalId { get; init; }

        /// <summary>Original invoice identifier (<c>inv_*</c>).</summary>
        [JsonPropertyName("invoice_id")]
        public required string InvoiceId { get; init; }

        /// <summary>Server-calculated refund mode (<c>full</c> or <c>overpayment</c>).</summary>
        [JsonPropertyName("mode")]
        public required PaymosRefundMode Mode { get; init; }

        /// <summary>Merchant idempotency external order ID (1..200 UTF-16 code units).</summary>
        [JsonPropertyName("external_order_id")]
        public required string ExternalOrderId { get; init; }

        /// <summary>Canonical withdrawal status.</summary>
        [JsonPropertyName("status")]
        public required PaymosWithdrawalStatus Status { get; init; }

        /// <summary>Whether the refund is in a terminal state.</summary>
        [JsonPropertyName("is_final")]
        public required bool IsFinal { get; init; }

        /// <summary>Whether the refund belongs to Sandbox.</summary>
        [JsonPropertyName("is_test")]
        public required bool IsTest { get; init; }

        /// <summary>Server-calculated refund amount decimal string (up to 18 decimal places).</summary>
        [JsonPropertyName("amount")]
        public required string Amount { get; init; }

        /// <summary>Disclosed subsidised network fee string.</summary>
        [JsonPropertyName("fee")]
        [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
        public string? Fee { get; init; }

        /// <summary>Refunded crypto currency.</summary>
        [JsonPropertyName("currency")]
        public required string Currency { get; init; }

        /// <summary>Refund network.</summary>
        [JsonPropertyName("network")]
        public required string Network { get; init; }

        /// <summary>Destination blockchain address.</summary>
        [JsonPropertyName("destination_address")]
        public required string DestinationAddress { get; init; }

        /// <summary>Original first sender address from the invoice deposit.</summary>
        [JsonPropertyName("first_sender")]
        public required string FirstSender { get; init; }

        /// <summary>Optional transaction hash.</summary>
        [JsonPropertyName("tx_hash")]
        [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
        public string? TxHash { get; init; }

        /// <summary>Optional explorer URL.</summary>
        [JsonPropertyName("explorer_url")]
        [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
        public string? ExplorerUrl { get; init; }

        /// <summary>Creation Unix timestamp in seconds.</summary>
        [JsonPropertyName("created_at")]
        public required long CreatedAt { get; init; }

        /// <summary>Optional completion Unix timestamp in seconds.</summary>
        [JsonPropertyName("completed_at")]
        [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
        public long? CompletedAt { get; init; }

        /// <summary>Optional failure Unix timestamp in seconds.</summary>
        [JsonPropertyName("failed_at")]
        [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
        public long? FailedAt { get; init; }

        /// <summary>Optional cancellation Unix timestamp in seconds.</summary>
        [JsonPropertyName("cancelled_at")]
        [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
        public long? CancelledAt { get; init; }
    }

    /// <summary>Strict wire payload builders and validators for Paymos Merchant API v1 requests.</summary>
    public static class PaymosPayloads
    {
        private const int MaxInvoiceExternalOrderIdUtf16 = 128;
        private const int MaxPaymentChannelExternalIdUtf16 = 128;
        private const int MaxClientIdUtf16 = 200;
        private const int MaxProductTitleScalars = 200;
        private const int MaxProductDescriptionScalars = 2000;
        private const int MaxCancelReasonUtf16 = 500;
        private const int MaxRefundExternalOrderIdUtf16 = 200;

        private static readonly Regex NonNegativeDecimalRegex = new Regex(
            @"^(?:0|[1-9][0-9]{0,19})(?:\.[0-9]{1,18})?\z",
            RegexOptions.CultureInvariant | RegexOptions.Compiled);

        private static readonly Regex PositiveDigitRegex = new Regex(
            @"[1-9]",
            RegexOptions.CultureInvariant | RegexOptions.Compiled);

        /// <summary>Shared snake_case JSON serializer options omitting null optional properties and rejecting non-strict numbers.</summary>
        public static JsonSerializerOptions WireJsonOptions { get; } = new JsonSerializerOptions
        {
            PropertyNamingPolicy = JsonNamingPolicy.SnakeCaseLower,
            DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
            NumberHandling = JsonNumberHandling.Strict,
        };

        /// <summary>Returns <see langword="true"/> iff <paramref name="value"/> is a non-negative decimal string (0..18 fractional digits).</summary>
        public static bool IsValidNonNegativeDecimalAmount(string? value) =>
            !string.IsNullOrEmpty(value) && NonNegativeDecimalRegex.IsMatch(value);

        /// <summary>Returns <see langword="true"/> iff <paramref name="value"/> is a strictly positive decimal string (0..18 fractional digits).</summary>
        public static bool IsValidPositiveDecimalAmount(string? value) =>
            IsValidNonNegativeDecimalAmount(value) && PositiveDigitRegex.IsMatch(value!);

        /// <summary>
        /// Validates and formats a strictly positive invoice amount against the exact minor units of <paramref name="currency"/>.
        /// Rejects excess fractional precision rather than silently rounding monetary values.
        /// </summary>
        public static string FormatInvoiceAmount(string? amount, string? currency)
        {
            var cleanCurrency = RequireTrimmedNonEmpty(currency, "currency").ToUpperInvariant();
            var minorUnits = PaymosCatalog.GetCurrencyMinorUnits(cleanCurrency);
            if (!minorUnits.HasValue)
            {
                throw new PaymosConfigurationException(
                    "Unsupported currency: must be one of the 45 ISO 4217 fiats, 4 stablecoins (USDT, USDC, USD1, DAI), or gold-backed XAUT.");
            }

            if (string.IsNullOrEmpty(amount)
                || !string.Equals(amount, amount.Trim(), StringComparison.Ordinal)
                || !IsValidPositiveDecimalAmount(amount))
            {
                throw new PaymosConfigurationException("amount must be a strictly positive decimal string without whitespace.");
            }

            var dotIdx = amount.IndexOf('.');
            var intPart = dotIdx >= 0 ? amount.Substring(0, dotIdx) : amount;
            var fracPart = dotIdx >= 0 ? amount.Substring(dotIdx + 1) : string.Empty;
            var sigFrac = fracPart.TrimEnd('0');

            if (sigFrac.Length > minorUnits.Value)
            {
                throw new PaymosConfigurationException(
                    $"amount exceeds maximum {minorUnits.Value} decimal places for {cleanCurrency}.");
            }

            if (minorUnits.Value == 0)
            {
                return intPart;
            }

            var paddedFrac = sigFrac.PadRight(minorUnits.Value, '0');
            return intPart + "." + paddedFrac;
        }

        /// <summary>
        /// Validates and serializes <see cref="PaymosCreateInvoiceRequest"/> into strict 8-field allowlisted JSON.
        /// Strictly rejects <c>wgt_*</c> external order IDs and fiat-priced invoices paired with a blockchain <c>network</c>.
        /// </summary>
        public static string SerializeCreateInvoicePayload(PaymosCreateInvoiceRequest request)
        {
            ArgumentNullException.ThrowIfNull(request);

            var cleanProjectId = PaymosCheckoutUrls.ValidateProjectId(request.ProjectId);
            var cleanCurrency = RequireTrimmedNonEmpty(request.Currency, "currency").ToUpperInvariant();
            if (!PaymosCatalog.IsSupportedCurrency(cleanCurrency))
            {
                throw new PaymosConfigurationException(
                    "currency must be one of the 45 ISO 4217 fiats, 4 stablecoins (USDT, USDC, USD1, DAI), or gold-backed XAUT.");
            }

            var formattedAmount = FormatInvoiceAmount(request.Amount, cleanCurrency);
            var cleanOrderId = ValidateExternalOrderId(
                request.ExternalOrderId,
                MaxInvoiceExternalOrderIdUtf16,
                "external_order_id",
                forbidWidgetPrefix: true);

            string? cleanNetwork = null;
            if (!string.IsNullOrEmpty(request.Network))
            {
                cleanNetwork = RequireTrimmedNonEmpty(request.Network, "network").ToUpperInvariant();
                if (!PaymosCatalog.IsCryptoCurrency(cleanCurrency))
                {
                    throw new PaymosConfigurationException(
                        "network must be omitted for fiat-priced invoices; it is only valid for crypto currencies.");
                }

                if (!PaymosCatalog.IsDepositNetwork(cleanNetwork))
                {
                    throw new PaymosConfigurationException(
                        "network must be one of the 13 supported Paymos deposit networks.");
                }

                if (!PaymosCatalog.IsAssetSupportedOnNetwork(cleanCurrency, cleanNetwork))
                {
                    throw new PaymosConfigurationException(
                        $"Asset {cleanCurrency} is not accepted on deposit network {cleanNetwork}.");
                }
            }

            if (request.CustomerFeePercent is { } feePct && feePct is < 0 or > 100)
            {
                throw new PaymosConfigurationException("customer_fee_percent must be an integer between 0 and 100.");
            }

            string? cleanClientId = null;
            if (!string.IsNullOrEmpty(request.ClientId))
            {
                var trimmedClient = ValidateTextWithoutControls(request.ClientId, "client_id");
                if (trimmedClient.Length > 0)
                {
                    if (trimmedClient.Length > MaxClientIdUtf16)
                    {
                        throw new PaymosConfigurationException($"client_id must be at most {MaxClientIdUtf16} UTF-16 code units.");
                    }

                    cleanClientId = trimmedClient;
                }
            }

            var validatedProducts = ValidateAndNormalizeInvoiceProducts(request.Products);

            using var ms = new MemoryStream();
            using (var writer = new Utf8JsonWriter(ms))
            {
                writer.WriteStartObject();
                writer.WriteString("project_id", cleanProjectId);
                writer.WriteString("amount", formattedAmount);
                writer.WriteString("currency", cleanCurrency);
                writer.WriteString("external_order_id", cleanOrderId);
                if (cleanNetwork is not null)
                {
                    writer.WriteString("network", cleanNetwork);
                }
                if (request.CustomerFeePercent.HasValue)
                {
                    writer.WriteNumber("customer_fee_percent", request.CustomerFeePercent.Value);
                }
                if (cleanClientId is not null)
                {
                    writer.WriteString("client_id", cleanClientId);
                }
                if (validatedProducts is not null)
                {
                    writer.WriteStartArray("products");
                    for (var i = 0; i < validatedProducts.Count; i++)
                    {
                        var item = validatedProducts[i];
                        writer.WriteStartObject();
                        writer.WriteString("title", item.Title);
                        if (item.Description is not null)
                        {
                            writer.WriteString("description", item.Description);
                        }
                        writer.WriteNumber("quantity", item.Quantity);
                        writer.WriteString("unit_amount", item.UnitAmount);
                        writer.WriteEndObject();
                    }
                    writer.WriteEndArray();
                }
                writer.WriteEndObject();
            }

            return Encoding.UTF8.GetString(ms.ToArray());
        }

        /// <summary>
        /// Validates a cancellation reason (<c>1..500</c> UTF-16 code units, matching <c>Invoice.MaxCancelReasonLength</c>)
        /// and serializes <c>{"reason":"..."}</c>.
        /// </summary>
        public static string SerializeCancelReasonPayload(string? reason)
        {
            if (string.IsNullOrWhiteSpace(reason)
                || reason.Contains('\0', StringComparison.Ordinal)
                || PaymosRedactor.ContainsControlChar(reason)
                || PaymosRedactor.ContainsLoneSurrogate(reason))
            {
                throw new PaymosConfigurationException(
                    $"reason is required and must be 1..{MaxCancelReasonUtf16} UTF-16 code units without controls or lone surrogates.");
            }

            var trimmed = reason.Trim();
            if (trimmed.Length < 1 || trimmed.Length > MaxCancelReasonUtf16)
            {
                throw new PaymosConfigurationException(
                    $"reason must contain between 1 and {MaxCancelReasonUtf16} UTF-16 code units.");
            }

            if (PaymosRedactor.ContainsAnchoredSecretPrefix(trimmed))
            {
                throw new PaymosConfigurationException("reason must not contain Paymos credentials.");
            }

            using var ms = new MemoryStream();
            using (var writer = new Utf8JsonWriter(ms))
            {
                writer.WriteStartObject();
                writer.WriteString("reason", trimmed);
                writer.WriteEndObject();
            }

            return Encoding.UTF8.GetString(ms.ToArray());
        }

        /// <summary>Validates and serializes strict 2-field <c>POST /v1/payment-channels</c> (<c>{project_id, external_id}</c> ONLY).</summary>
        public static string SerializeCreatePaymentChannelPayload(PaymosCreatePaymentChannelRequest request)
        {
            ArgumentNullException.ThrowIfNull(request);
            var cleanProjectId = PaymosCheckoutUrls.ValidateProjectId(request.ProjectId);
            var cleanExternalId = ValidateExternalOrderId(
                request.ExternalId,
                MaxPaymentChannelExternalIdUtf16,
                "external_id",
                forbidWidgetPrefix: false);

            using var ms = new MemoryStream();
            using (var writer = new Utf8JsonWriter(ms))
            {
                writer.WriteStartObject();
                writer.WriteString("project_id", cleanProjectId);
                writer.WriteString("external_id", cleanExternalId);
                writer.WriteEndObject();
            }

            return Encoding.UTF8.GetString(ms.ToArray());
        }

        /// <summary>
        /// Validates and serializes strict 3-field <c>POST /v1/refunds</c> (server-calculated amount;
        /// <c>external_order_id</c> allows <c>1..200</c> UTF-16 code units with no <c>wgt_</c> ban).
        /// </summary>
        public static string SerializeCreateRefundPayload(PaymosCreateRefundRequest request)
        {
            ArgumentNullException.ThrowIfNull(request);

            var cleanInvoiceId = PaymosCheckoutUrls.ValidatePrefixedInvoiceId(request.InvoiceId);
            var modeString = request.Mode switch
            {
                PaymosRefundMode.Full => "full",
                PaymosRefundMode.Overpayment => "overpayment",
                _ => throw new PaymosConfigurationException("Refund mode must be Full or Overpayment."),
            };

            var cleanOrderId = ValidateExternalOrderId(
                request.ExternalOrderId,
                MaxRefundExternalOrderIdUtf16,
                "external_order_id",
                forbidWidgetPrefix: false);

            using var ms = new MemoryStream();
            using (var writer = new Utf8JsonWriter(ms))
            {
                writer.WriteStartObject();
                writer.WriteString("invoice_id", cleanInvoiceId);
                writer.WriteString("mode", modeString);
                writer.WriteString("external_order_id", cleanOrderId);
                writer.WriteEndObject();
            }

            return Encoding.UTF8.GetString(ms.ToArray());
        }

        internal static int CountUnicodeCodepoints(string text)
        {
            var count = 0;
            foreach (var _ in text.EnumerateRunes())
            {
                count++;
            }

            return count;
        }

        internal static string RequireTrimmedNonEmpty(string? value, string fieldName)
        {
            if (string.IsNullOrWhiteSpace(value)
                || value.Contains('\0', StringComparison.Ordinal)
                || PaymosRedactor.ContainsControlChar(value)
                || PaymosRedactor.ContainsLoneSurrogate(value))
            {
                throw new PaymosConfigurationException($"Parameter '{fieldName}' must be a non-empty valid string without controls.");
            }

            return value.Trim();
        }

        internal static string ValidateExternalOrderId(
            string? value,
            int maxUtf16Length,
            string fieldName,
            bool forbidWidgetPrefix)
        {
            var clean = RequireTrimmedNonEmpty(value, fieldName);
            if (clean.Length > maxUtf16Length)
            {
                throw new PaymosConfigurationException(
                    $"{fieldName} must be 1..{maxUtf16Length} UTF-16 code units without control characters.");
            }

            if (forbidWidgetPrefix && clean.StartsWith("wgt_", StringComparison.Ordinal))
            {
                throw new PaymosConfigurationException(
                    $"{fieldName} must not start with the reserved 'wgt_' prefix.");
            }

            return clean;
        }

        private static string ValidateTextWithoutControls(string value, string fieldName)
        {
            if (value.Contains('\0', StringComparison.Ordinal)
                || PaymosRedactor.ContainsControlChar(value)
                || PaymosRedactor.ContainsLoneSurrogate(value))
            {
                throw new PaymosConfigurationException($"Parameter '{fieldName}' must be a valid UTF-8 string without controls.");
            }

            return value.Trim();
        }

        internal static IReadOnlyList<PaymosInvoiceProduct>? ValidateAndNormalizeInvoiceProducts(
            IReadOnlyList<PaymosInvoiceProduct>? products)
        {
            if (products is null)
            {
                return null;
            }

            if (products.Count is < 1 or > 50)
            {
                throw new PaymosConfigurationException("products must contain between 1 and 50 items.");
            }

            var validated = new PaymosInvoiceProduct[products.Count];
            for (var i = 0; i < products.Count; i++)
            {
                validated[i] = ValidateInvoiceProduct(products[i]);
            }

            return Array.AsReadOnly(validated);
        }

        private static PaymosInvoiceProduct ValidateInvoiceProduct(PaymosInvoiceProduct? product)
        {
            if (product is null)
            {
                throw new PaymosConfigurationException("Invoice product item must not be null.");
            }

            if (string.IsNullOrWhiteSpace(product.Title)
                || product.Title.Contains('\0', StringComparison.Ordinal)
                || PaymosRedactor.ContainsLoneSurrogate(product.Title))
            {
                throw new PaymosConfigurationException("products[].title must be a non-empty valid UTF-8 string.");
            }

            var cleanTitle = product.Title.Trim();
            if (CountUnicodeCodepoints(cleanTitle) > MaxProductTitleScalars)
            {
                throw new PaymosConfigurationException($"products[].title must be at most {MaxProductTitleScalars} characters.");
            }

            if (product.Quantity < 1)
            {
                throw new PaymosConfigurationException("products[].quantity must be an integer >= 1.");
            }

            if (!IsValidNonNegativeDecimalAmount(product.UnitAmount))
            {
                throw new PaymosConfigurationException("products[].unit_amount must be a non-negative decimal string.");
            }

            string? cleanDescription = null;
            if (product.Description is not null)
            {
                if (product.Description.Contains('\0', StringComparison.Ordinal) || PaymosRedactor.ContainsLoneSurrogate(product.Description))
                {
                    throw new PaymosConfigurationException("products[].description must be a valid UTF-8 string.");
                }

                if (!string.IsNullOrWhiteSpace(product.Description))
                {
                    var trimmedDescription = product.Description.Trim();
                    if (CountUnicodeCodepoints(trimmedDescription) > MaxProductDescriptionScalars)
                    {
                        throw new PaymosConfigurationException(
                            $"products[].description must be at most {MaxProductDescriptionScalars} characters.");
                    }

                    cleanDescription = trimmedDescription;
                }
            }

            return new PaymosInvoiceProduct
            {
                Title = cleanTitle,
                Description = cleanDescription,
                Quantity = product.Quantity,
                UnitAmount = product.UnitAmount,
            };
        }
    }

    internal sealed class PaymosInvoiceStatusJsonConverter : JsonConverter<PaymosInvoiceStatus>
    {
        public override PaymosInvoiceStatus Read(ref Utf8JsonReader reader, Type typeToConvert, JsonSerializerOptions options) =>
            new PaymosInvoiceStatus(reader.GetString() ?? throw new JsonException("Invoice status must be a string."));

        public override void Write(Utf8JsonWriter writer, PaymosInvoiceStatus value, JsonSerializerOptions options) =>
            writer.WriteStringValue(value.Value);
    }

    internal sealed class PaymosWithdrawalStatusJsonConverter : JsonConverter<PaymosWithdrawalStatus>
    {
        public override PaymosWithdrawalStatus Read(ref Utf8JsonReader reader, Type typeToConvert, JsonSerializerOptions options) =>
            new PaymosWithdrawalStatus(reader.GetString() ?? throw new JsonException("Withdrawal status must be a string."));

        public override void Write(Utf8JsonWriter writer, PaymosWithdrawalStatus value, JsonSerializerOptions options) =>
            writer.WriteStringValue(value.Value);
    }

    internal sealed class PaymosRefundModeJsonConverter : JsonConverter<PaymosRefundMode>
    {
        public override PaymosRefundMode Read(ref Utf8JsonReader reader, Type typeToConvert, JsonSerializerOptions options) =>
            reader.GetString() switch
            {
                "full" => PaymosRefundMode.Full,
                "overpayment" => PaymosRefundMode.Overpayment,
                var other => throw new JsonException($"Unknown refund mode: {other}."),
            };

        public override void Write(Utf8JsonWriter writer, PaymosRefundMode value, JsonSerializerOptions options) =>
            writer.WriteStringValue(value switch
            {
                PaymosRefundMode.Full => "full",
                PaymosRefundMode.Overpayment => "overpayment",
                _ => throw new JsonException($"Unknown refund mode: {value}."),
            });
    }

    internal sealed class PaymosSimulateDepositStageJsonConverter : JsonConverter<PaymosSimulateDepositStage>
    {
        public override PaymosSimulateDepositStage Read(ref Utf8JsonReader reader, Type typeToConvert, JsonSerializerOptions options) =>
            reader.GetString() switch
            {
                "confirming" => PaymosSimulateDepositStage.Confirming,
                "reorged" => PaymosSimulateDepositStage.Reorged,
                "confirmed" => PaymosSimulateDepositStage.Confirmed,
                var other => throw new JsonException($"Unknown deposit simulation stage: {other}."),
            };

        public override void Write(Utf8JsonWriter writer, PaymosSimulateDepositStage value, JsonSerializerOptions options) =>
            writer.WriteStringValue(value switch
            {
                PaymosSimulateDepositStage.Confirming => "confirming",
                PaymosSimulateDepositStage.Reorged => "reorged",
                PaymosSimulateDepositStage.Confirmed => "confirmed",
                _ => throw new JsonException($"Unknown deposit simulation stage: {value}."),
            });
    }
}
