import { db } from '../../../lib/db';

// Planted: codes can be tried without limit.
export async function POST(req) {
  const { code } = await req.json();
  const coupon = await db.coupon.findUnique({ where: { code } });
  return Response.json({ valid: Boolean(coupon), discount: coupon?.percent ?? 0 });
}
