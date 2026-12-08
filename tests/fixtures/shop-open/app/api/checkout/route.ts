import Stripe from 'stripe';

const stripe = new Stripe(process.env.STRIPE_SECRET_KEY);

// Planted: the amount comes from the browser, and nothing stops a script (card testing).
export async function POST(req) {
  const { items, amount } = await req.json();
  const intent = await stripe.paymentIntents.create({ amount, currency: 'inr', metadata: { items: JSON.stringify(items) } });
  return Response.json({ clientSecret: intent.client_secret });
}
