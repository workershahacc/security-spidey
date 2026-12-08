import Stripe from 'stripe';
import { db } from '../../../../lib/db';

const stripe = new Stripe(process.env.STRIPE_SECRET_KEY);

export async function POST(req) {
  let event;
  try {
    event = stripe.webhooks.constructEvent(await req.text(), req.headers.get('stripe-signature'), process.env.STRIPE_WEBHOOK_SECRET);
  } catch {
    return new Response('Bad signature', { status: 400 });
  }
  const first = await db.$queryRaw`insert into processed_events (id) values (${event.id}) on conflict do nothing returning id`;
  if (!first.length) return new Response('Already handled');
  if (event.type === 'checkout.session.completed' && event.data.object.payment_status === 'paid') {
    await db.order.update({ where: { id: event.data.object.metadata.orderId }, data: { status: 'paid' } });
  }
  return new Response('ok');
}
