import Stripe from 'stripe';
import { db } from '../../../lib/db';
import { verifyTurnstile } from '../../../lib/guards';

const stripe = new Stripe(process.env.STRIPE_SECRET_KEY);

export async function POST(req) {
  const { items, token } = await req.json();
  if (!(await verifyTurnstile(token, req.headers.get('cf-connecting-ip')))) return new Response('Bot check failed', { status: 403 });
  let total = 0;
  for (const item of items) {
    const product = await db.product.findUnique({ where: { id: item.id } });
    total += product.price * Math.max(1, Math.min(10, item.quantity));
  }
  const intent = await stripe.paymentIntents.create({ amount: total, currency: 'inr' });
  return Response.json({ clientSecret: intent.client_secret });
}
