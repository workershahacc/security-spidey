import { db } from '../../../../lib/db';

// Planted: any order can be read by changing the ID.
export async function GET(req, { params }) {
  const order = await db.order.findUnique({ where: { id: params.id } });
  return Response.json(order);
}
