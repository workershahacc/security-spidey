// Anything that takes money: webhooks, prices, "paid" flags, checkout abuse, card data.
// Identifiers come from each provider's own documentation (linked in docs/sources.md).
import { SIGNALS } from '../gates.mjs';
import { at, codeFiles, finding, fromRequest, HANDLER, requestNames } from './common.mjs';

const PROVIDERS = [
  ['Stripe', /stripe/i, true],
  ['Razorpay', /razorpay/i, true],
  ['PayPal', /paypal/i, true],
  ['Cashfree', /cashfree/i, true],
  ['PhonePe', /phonepe/i, true],
  ['Paytm', /paytm/i, true],
  ['Lemon Squeezy', /lemon[-_ ]?squeezy|lmsqueezy/i, true],
  ['Paddle', /paddle/i, true],
  ['Square', /squareup|square[-_]?(?:webhook|signature)|x-square-hmacsha256/i, true],
  ['Polar', /polar[-_.]?sh|@polar-sh/i, true],
  ['Mollie', /mollie/i, true],
  ['Instamojo', /instamojo/i, true],
  ['Telegram', /telegram/i, false],
  ['Discord', /discord/i, false],
  ['WhatsApp', /whatsapp|graph\.facebook\.com/i, false],
  ['GitHub', /x-hub-signature|github[-_]?webhook/i, false],
];

// Proof that a webhook's sender was checked: each provider's own verify call, or an HMAC compared in constant time.
const VERIFIED =
  /\bconstructEvent(?:Async)?\s*\(|\bparseEventNotification(?:Async)?\s*\(|\bvalidateWebhookSignature\s*\(|\bvalidatePaymentVerification\s*\(|verify-webhook-signature|\bverifyWebhookSignature\s*\(|\bPGVerifyWebhookSignature\s*\(|\bvalidateCallback\s*\(|\bverifySignature(?:ByString)?\s*\(|webhooks\.unmarshal\s*\(|\bvalidateEvent\s*\(|\bWebhook\s*\([^)]*\)\s*\.verify\s*\(|\bwh\.verify\s*\(|crypto\.subtle\.verify\s*\(|\bverifyKey\s*\(|sign\.detached\.verify\s*\(|createHmac\s*\([\s\S]{0,400}?(?:timingSafeEqual|===|!==|compare_digest)|hmac\.new\s*\([\s\S]{0,400}?compare_digest|x-telegram-bot-api-secret-token[\s\S]{0,300}?(?:===|!==|timingSafeEqual)|\bpayments\.get\s*\(/i;
const SWITCHED_OFF = /\b(?:constructEventWithoutVerification|parseEventNotificationWithoutVerification)\s*\(/;
const NO_TOLERANCE = /\bconstructEvent(?:Async)?\s*\([^;]*?,[^;]*?,[^;]*?,\s*0\s*\)/;
const WEBHOOK_NAME = /webhook|hook|ipn|callback|notify|notification|razorpay|stripe|paypal|cashfree|phonepe|paytm|lemon|paddle|square|polar|mollie|telegram|discord|whatsapp|bot/i;
const WEBHOOK_TEXT = /stripe-signature|x-razorpay-signature|paypal-transmission|x-webhook-signature|x-phonepe|x-signature|paddle-signature|x-square-hmacsha256|webhook-signature|x-mollie-signature|x-telegram-bot-api-secret-token|x-signature-ed25519|x-hub-signature|checkout\.session\.completed|payment_intent\.succeeded|payment\.captured|order\.paid|PAYMENT\.CAPTURE\.COMPLETED|event\.type\s*===|update\.message|interaction\.type/i;
const DEDUPE = /\bevent\.id\b|event_id|eventId|x-razorpay-event-id|webhook-id|idempoten|on\s+conflict|\.upsert\s*\(|processed_?events|already\s+processed|unique/i;

const PAYMENT_CREATE = /checkout\.sessions\.create\s*\(|paymentIntents\.create\s*\(|orders\.create\s*\(|createOrder\s*\(|\/v2\/checkout\/orders|\/pg\/orders|api\.razorpay\.com\/v1\/orders|paymentLinks\.create\s*\(|subscriptions\.create\s*\(|invoices\.create\s*\(/;
const MONEY_FIELDS = 'price|amount|total|subtotal|unit_amount|unitAmount|cost|discount|discountAmount|currency';

const id = (where) => where.replace(/#.*$/, '');
export const BROWSER_CALLBACK = /razorpay_payment_id/;

export function auditMoney(project, gates) {
  const findings = [];
  const add = (f) => findings.push(finding(f));
  const seenWebhook = new Set();

  for (const unit of gates.units) {
    const text = unit.text;
    const name = unit.where;
    const provider = PROVIDERS.find(([, re]) => re.test(text) || re.test(name));
    // Razorpay's checkout handler is called by the browser, not by Razorpay: it is checked further down.
    const isWebhook = provider && (WEBHOOK_NAME.test(name) || WEBHOOK_TEXT.test(text)) && !BROWSER_CALLBACK.test(text);

    if (isWebhook) {
      seenWebhook.add(id(name));
      const [who, , money] = provider;
      if (SWITCHED_OFF.test(text)) {
        add({ severity: 'critical', title: 'Webhook signature check is switched off', where: name, impact: `Anyone can send this endpoint a fake ${who} message, for example "payment succeeded", and your code will act on it.`, fix: 'Use constructEvent (or the provider\'s verify call) with the raw request body and your signing secret.', verify: 'Send a test event from the provider dashboard (it passes) and a hand-made request without a valid signature (it is refused with 400).', sheet: 'webhooks' });
      } else if (!VERIFIED.test(text)) {
        add({
          severity: money ? 'critical' : 'high',
          title: money ? 'Payment webhook accepts messages nobody signed' : 'Webhook accepts messages nobody signed',
          where: name,
          impact: money ? `Anyone who finds this address can post a fake ${who} "paid" message and get orders marked paid or goods sent without paying.` : `Anyone who finds this address can send it fake ${who} messages and make your bot act on them.`,
          fix: `Verify the ${who} signature on the raw body before doing anything (see the provider's webhook docs), and refuse the request when the secret is missing.`,
          verify: 'Send a hand-made request with no or a wrong signature: it must be refused before any database write.',
          sheet: 'webhooks',
        });
      } else if (NO_TOLERANCE.test(text)) {
        add({ severity: 'medium', title: 'Webhook signature has no time limit', where: name, impact: 'An old signed message captured once can be replayed later.', fix: 'Leave the tolerance at its default (300 seconds for Stripe).', sheet: 'webhooks' });
      }
      if (money && SIGNALS.writes.test(text) && !DEDUPE.test(text)) {
        add({ severity: 'medium', title: 'The same payment message can be counted twice', where: name, impact: 'Providers retry webhooks. Without remembering which event IDs were handled, one payment can credit an order, a balance or stock twice.', fix: 'Store each event ID with a unique constraint and skip ones already seen (insert ... on conflict do nothing returning id).', verify: 'Resend the same event from the provider dashboard twice: the second delivery changes nothing.', sheet: 'webhooks' });
      }
      continue;
    }

    if (PAYMENT_CREATE.test(text)) {
      const names = requestNames(text);
      const priced = new RegExp(String.raw`(?:${MONEY_FIELDS})\s*:\s*(?:Number\(|parseInt\(|parseFloat\(|Math\.round\()?\s*${fromRequest(names, MONEY_FIELDS)}|line_items\s*:\s*${fromRequest(names, 'items|line_items|lineItems|cart')}|price_data\s*:\s*${fromRequest(names, 'price_data|priceData')}`, 'i');
      // Shorthand ({ amount }) with a name that came from the request.
      const money = [...names].filter(([, field]) => new RegExp(`^(?:${MONEY_FIELDS})$`, 'i').test(field ?? '')).map(([n]) => n);
      const shorthand = money.length ? new RegExp(String.raw`(?:${PAYMENT_CREATE.source})[\s\S]{0,300}?[{,]\s*(?:${money.join('|')})\s*[,}]`) : null;
      const m = text.match(priced) ?? (shorthand && text.match(shorthand));
      if (m) {
        add({ severity: 'high', title: 'Price or amount comes from the browser', where: name, impact: 'A buyer can edit the request and pay 1 instead of 1000, or apply any discount they like.', detail: `The payment is created with a value taken from the request (${m[0].slice(0, 80)}).`, fix: 'Send only product IDs and quantities from the browser. Look up prices, discounts and totals on the server.', verify: 'Change the amount in the request (for example in the browser dev tools on a local copy): the charge must still be the real price.', sheet: 'payments' });
      }
      const s = Object.fromEntries(['botCheck', 'login', 'rateLimit'].map((k) => [k, SIGNALS[k].test(text)]));
      if (!s.botCheck && !s.login) {
        const hosted = /checkout\.sessions\.create/.test(text) && !/paymentIntents\.create/.test(text);
        add({ severity: hosted ? 'medium' : 'high', title: 'Checkout can be driven by a script (card testing)', where: name, impact: 'Fraudsters use open payment forms to test stolen cards in bulk. You pay the fees and disputes, and the provider may close your account.', detail: hosted ? 'Hosted Stripe Checkout adds its own CAPTCHA, but this endpoint can still be called in a loop to create sessions.' : 'No bot check, login or limit was seen in front of the payment call.', fix: 'Put a server-verified bot check (Turnstile, hCaptcha) or a login before creating the payment, add a per-network limit, and turn on the provider\'s fraud rules.', sheet: 'payments' });
      }
    }

    if (/\b(?:coupon|promo(?:tion)?_?code|voucher|gift[_-]?card|discount_?code|redeem)\b/i.test(text) && !SIGNALS.rateLimit.test(text) && !SIGNALS.botCheck.test(text)) {
      add({ severity: 'medium', title: 'Coupon or gift-card codes can be guessed', where: name, impact: 'A script can try thousands of codes until one works, then spend or share them.', fix: 'Limit attempts per network and per account, use long random codes, and require a login to redeem.', sheet: 'logic' });
    }

    if (/(?:^|\/)admin(?:\/|\.|$)|#admin/i.test(name) && !SIGNALS.login.test(text) && !SIGNALS.signed.test(text) && !SIGNALS.guard.test(text)) {
      add({ severity: 'high', title: 'Admin endpoint with no login seen', where: name, impact: 'Anyone who guesses the address can use your admin functions: change orders, prices or users.', fix: 'Require a signed-in admin on the server, on every admin route.', verify: 'Call the route signed out: it must answer 401 or 403.', sheet: 'access' });
    }
  }

  for (const file of codeFiles(project)) {
    const text = file.text;
    // Lesson: an order marked paid because the browser came back from checkout.
    if (/(?:^|\/)(?:[\w-]*(?:success|return|thank[-_]?you|complete|confirm)\w*)(?:\/|\.)/i.test(file.name) && !seenWebhook.has(file.name)) {
      const marks = text.match(/(?:status|payment_status|paymentStatus|state)\s*[:=]\s*['"](?:paid|completed|succeeded|success|confirmed)['"]|\b(?:is_?paid|paid)\s*[:=]\s*true\b|\bmark(?:As)?Paid\s*\(/i);
      if (marks && !/checkout\.sessions\.retrieve|paymentIntents\.retrieve|payments\.fetch|orders\.fetch|validatePaymentVerification|\/v2\/checkout\/orders\/[^'"]*capture|payment_status\s*===?\s*['"]paid['"]/.test(text)) {
        add({ severity: 'high', title: 'Order marked paid because the browser came back', where: at(file, text, marks.index), impact: 'Anyone can open the success page address without paying and get the order marked paid.', fix: 'Mark orders paid only from a verified webhook, or by fetching the payment from the provider on the server and checking its status and amount.', verify: 'Open the success address by hand for an unpaid order: it must stay unpaid.', sheet: 'payments' });
      }
    }
    // Razorpay checkout: the browser hands back payment ID and signature; the server must check them.
    const rp = text.match(/razorpay_signature/);
    if (rp && /razorpay_payment_id/.test(text) && !VERIFIED.test(text) && HANDLER.test(text)) {
      add({ severity: 'critical', title: 'Razorpay payment accepted without checking its signature', where: at(file, text, rp.index), impact: 'Anyone can post made-up payment IDs and get the order confirmed without paying.', fix: 'Call validatePaymentVerification({ order_id, payment_id }, signature, secret) with the order ID your server created, before marking the order paid.', sheet: 'payments' });
    }
    // Card numbers belong in the provider's hosted fields, never in your form or server.
    const card = text.match(/name\s*=\s*["'](?:card[-_]?number|cc[-_]?(?:number|num)|cvv|cvc|card[-_]?cvc|security[-_]?code)["']|autocomplete\s*=\s*["']cc-(?:number|csc)["']|\b(?:req\.body|body|data|values|form)\??\.(?:cardNumber|card_number|cvv|cvc)\b/i);
    if (card) {
      add({ severity: 'high', title: 'Card details pass through your own code', where: at(file, text, card.index), impact: 'If your site or server is ever compromised, the attacker collects card numbers, and handling them yourself brings card-industry (PCI) obligations.', fix: "Use the provider's hosted checkout or embedded fields (Stripe Checkout or Elements, Razorpay Checkout), so card numbers never touch your pages' code or your server.", sheet: 'payments' });
    }
  }
  return findings;
}
