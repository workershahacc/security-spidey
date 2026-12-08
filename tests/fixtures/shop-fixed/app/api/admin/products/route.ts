import { db } from '../../../../lib/db';
import { requireAdmin } from '../../../../lib/guards';

export async function POST(req) {
  await requireAdmin();
  const { id, price } = await req.json();
  await db.product.update({ where: { id }, data: { price } });
  return Response.json({ ok: true });
}
