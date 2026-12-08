import { db } from '../../../../lib/db';

// Planted: an admin route with no login.
export async function POST(req) {
  const { id, price } = await req.json();
  await db.product.update({ where: { id }, data: { price } });
  return Response.json({ ok: true });
}
