Feature: Paymos Sandbox Invoice Lifecycle and Checkout Binding
  Deterministic BDD flows for Paymos invoices, signed chain IDs,
  late payments, cancellations, refunds, and provisioning Payment Channels.

  Scenario: Standard USDT invoice settles cleanly with matching Hosted Checkout URL
    Given a Paymos sandbox webhook secret
    And a Paymos invoice in status "awaiting_payment" for "49.50" "USDT" on "TRC20"
    When Paymos delivers a signed "invoice.confirming" webhook
    Then the webhook verification should succeed
    And the invoice state should be "confirming"
    When Paymos delivers a signed "invoice.paid" webhook
    Then the webhook verification should succeed
    And the invoice state should be "paid"
    And the invoice payment chain id should be 728126428
    And the Paymos checkout URL should match the invoice
    And the redacted output should not contain any active secrets

  Scenario: Gold-backed XAUT invoice settles as paid_over and accepts server-calculated refund
    Given a Paymos sandbox webhook secret
    And a Paymos invoice in status "awaiting_payment" for "0.025000" "XAUT" on "ERC20" using short checkout URL
    When Paymos delivers a signed "invoice.paid_over" webhook
    Then the webhook verification should succeed
    And the invoice state should be "paid_over"
    And the invoice payment chain id should be 1
    And the Paymos checkout URL should match the invoice
    When the merchant requests a "overpayment" refund with external order id "wgt_refund_order_01"
    Then the redacted output should not contain any active secrets

  Scenario Outline: Non-EVM deposit networks report exact signed negative chain IDs
    Given a Paymos sandbox webhook secret
    And a Paymos invoice in status "awaiting_payment" for "<amount>" "<asset>" on "<network>"
    When Paymos delivers a signed "invoice.paid" webhook
    Then the webhook verification should succeed
    And the invoice state should be "paid"
    And the invoice payment chain id should be <chain_id>
    And the Paymos checkout URL should match the invoice

    Examples:
      | amount | asset | network | chain_id |
      | 10.50  | USDT  | TON     | -239     |
      | 25.00  | USDC  | SOL     | -2       |
      | 15.00  | USDT  | NEAR    | -15      |
      | 30.00  | USDC  | SUI     | -21      |

  Scenario: Late payment on an expired invoice preserves terminal status with paid_late_at set
    Given a Paymos sandbox webhook secret
    And a Paymos invoice in status "expired" for "100.00" "USDC" on "BASE"
    When Paymos delivers a signed "invoice.paid_late" webhook
    Then the webhook verification should succeed
    And the invoice should preserve terminal status "expired" with paid_late_at set
    And the invoice payment chain id should be 8453

  Scenario: Late payment on an underpaid invoice preserves terminal status with paid_late_at set
    Given a Paymos sandbox webhook secret
    And a Paymos invoice in status "underpaid" for "50.00" "USDT" on "ARBITRUM"
    When Paymos delivers a signed "invoice.paid_late" webhook
    Then the webhook verification should succeed
    And the invoice should preserve terminal status "underpaid" with paid_late_at set
    And the invoice payment chain id should be 42161

  Scenario: Fiat awaiting_client invoice cancels cleanly while confirmed invoice rejects cancellation
    Given a Paymos invoice in status "awaiting_client" for "1500" "JPY"
    When the merchant cancels the invoice with reason "Customer abandoned checkout before asset selection."
    Then the invoice state should be "cancelled"
    Given a Paymos invoice in status "awaiting_payment" for "12.500" "KWD" on "POLYGON"
    When the merchant cancels the invoice with reason "Late cancel attempt after network selection."
    Then the operation should fail with RFC 9457 status 409 and code "invoice_cannot_be_cancelled"
    And the invoice state should be "awaiting_payment"

  Scenario: Provisioning Payment Channel omits address and minimum deposit
    Given a Paymos payment channel for customer "cust-42" in status "provisioning" on "TRC20,TON"
    Then the payment channel network "TRC20" should omit address and minimum deposit
    And the payment channel network "TON" should omit address and minimum deposit
