Feature: Paymos Signed Webhook Verification and Security Controls
  Constant-time X-Webhook-Signature verification, dual-secret rotation,
  is_test-partitioned idempotency, RFC 9457 failure responses, and automatic output redaction.

  Scenario: Dual-secret rotation accepts webhooks signed with primary and previous secrets
    Given a Paymos dual-secret rotation window
    And a Paymos invoice in status "awaiting_payment" for "20.00" "USDT" on "OPTIMISM"
    When Paymos delivers a signed "invoice.confirming" webhook signed with the previous secret
    Then the webhook verification should succeed
    And the invoice state should be "confirming"
    When Paymos delivers a signed "invoice.paid" webhook
    Then the webhook verification should succeed
    And the invoice state should be "paid"
    And the redacted output should not contain any active secrets

  Scenario: Replayed webhook delivery is deduplicated without double processing
    Given a Paymos sandbox webhook secret
    And a Paymos invoice in status "awaiting_payment" for "75.00" "DAI" on "ERC20"
    When Paymos delivers a signed "invoice.paid" webhook
    Then the webhook verification should succeed
    And the invoice state should be "paid"
    When Paymos delivers the same signed webhook again
    Then the webhook verification should succeed
    And the webhook delivery should be marked as duplicate
    And the invoice state should be "paid"

  Scenario: Tampered webhook signature fails with RFC 9457 401 invalid_signature
    Given a Paymos sandbox webhook secret
    And a Paymos invoice in status "awaiting_payment" for "35.00" "USDC" on "AVAX"
    When Paymos delivers a tampered webhook signature
    Then the webhook verification should fail with RFC 9457 status 401 and code "invalid_signature"
    And the invoice state should be "awaiting_payment"
    And the redacted output should not contain any active secrets

  Scenario: Expired webhook timestamp fails with RFC 9457 401 timestamp_expired
    Given a Paymos sandbox webhook secret
    And a Paymos invoice in status "awaiting_payment" for "18.00" "USD1" on "SOL"
    When Paymos delivers an expired webhook timestamp skewed by 600 seconds
    Then the webhook verification should fail with RFC 9457 status 401 and code "timestamp_expired"
    And the invoice state should be "awaiting_payment"

  Scenario: Non-canonical legacy webhook header fails with RFC 9457 400 forbidden_legacy_header
    Given a Paymos sandbox webhook secret
    And a Paymos invoice in status "awaiting_payment" for "12.00" "USDT" on "PLASMA"
    When Paymos delivers a webhook using a forbidden legacy signature header
    Then the webhook verification should fail with RFC 9457 status 400 and code "forbidden_legacy_header"
    And the invoice state should be "awaiting_payment"
