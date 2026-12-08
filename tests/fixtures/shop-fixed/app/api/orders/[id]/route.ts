import { getServerSession } from 'next-auth';
import { db } from '../../../../lib/db';

export async function GET(req, { params }) {
  const session = await getServerSession();
  if (!session) return new Response('Sign in', { status: 401 });
  const order = await db.order.findFirst({ where: { id: params.id, userId: session.user.id } });
  return order ? Response.json(order) : new Response('Not found', { status: 404 });
}
