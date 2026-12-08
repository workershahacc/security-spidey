import { db } from '../../../../lib/db';

// Planted: the event is parsed without checking its signature, and the same event is counted twice.
export async function POST(req) {
  const event = JSON.parse(await req.text());
  if (event.type === 'checkout.session.completed') {
    await db.order.update({ where: { id: event.data.object.metadata.orderId }, data: { status: 'paid' } });
  }
  return new Response('ok');
}
