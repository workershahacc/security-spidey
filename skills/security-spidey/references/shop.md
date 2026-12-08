# Shops and payments

What an attacker wants from a shop: goods without paying, your payment account as a card-testing machine, customers' orders and addresses, and your admin pages.

## Checked automatically

- Payment webhooks with no signature check, a check switched off (`constructEventWithoutVerification`), or a time limit of 0; payment messages that can be counted twice.
- Prices, amounts or discounts read from the request body.
- An order marked paid because the browser reached the success or return page.
- Razorpay checkout accepted without `validatePaymentVerification`.
- Checkout or donation endpoints with no bot check (card testing), coupon lookups with no limit.
- Card numbers or CVCs passing through the owner's own server.
- Admin routes with no login, orders fetched by ID with no owner check (a starting list from route names).

## Trace by hand

1. **Where the price comes from.** Follow the amount from the request to the payment call. It must come from the server's own product table, coupon table and stock count. Quantities must be positive whole numbers with a ceiling.
2. **What the webhook trusts.** After verifying the signature, it must also check that the amount, currency and order ID match the order the server created, and that `payment_status` is paid. Fulfilment runs from the webhook, never from the success page, because the buyer may never load it.
3. **Running twice.** Fulfilment must cope with the same event arriving twice, or two events at once for the same session: record each processed event ID (and the object ID plus event type) in one statement before acting.
4. **Who can see an order.** Every query by order ID also filters by the signed-in customer, or uses an unguessable token sent only to the buyer.
5. **Stock and cash on delivery.** Can one person reserve all the stock without paying (denial of inventory), or place many cash-on-delivery orders to fake addresses? Hold stock briefly, limit unpaid orders per account and per network, and confirm COD orders by phone or OTP for new customers.
6. **Scalping and limited drops.** If items sell out fast, limit per account and per card, and put the bot check on the add-to-cart and checkout steps, not only on sign-up.

## Fixes to recommend

- Use the provider's hosted checkout (Stripe Checkout, Payment Element, Razorpay Standard Checkout): card data never touches the server, and Stripe's includes its own anti-card-testing CAPTCHA.
- Verify every webhook with the provider's own function, over the raw request body. Names per provider: `stripe.webhooks.constructEvent`, Razorpay `validateWebhookSignature`, Cashfree `PGVerifyWebhookSignature`, Paddle `webhooks.unmarshal`, Square `WebhooksHelper.verifySignature`, Polar `validateEvent`. Mollie's classic webhooks are unsigned: fetch the payment by ID from the API instead of trusting the body.
- For card testing: a server-verified bot check on every payment and card-setup request, a login before payment where it fits, a per-network limit on new customers per day, and the provider's fraud rules (Stripe Radar velocity rules).
- Coupons: long random codes, a per-account and per-network limit on lookups, and a single-use flag set in the same statement that applies it.

## In the dashboards (By hand)

- The webhook signing secret is set, and live keys are only on the live site.
- Fraud rules are on; allowed redirect domains list only yours.
- Card-testing guidance: <https://docs.stripe.com/disputes/prevention/card-testing>. Fulfilment from webhooks: <https://docs.stripe.com/checkout/fulfillment>.
