import { Ratelimit } from '@upstash/ratelimit';
import { db } from '../../../lib/db';

const ratelimit = new Ratelimit({ limiter: Ratelimit.slidingWindow(5, '10 m') });

export async function POST(req) {
  const { success } = await ratelimit.limit(req.headers.get('x-forwarded-for') ?? 'unknown');
  if (!success) return new Response('Too many tries', { status: 429 });
  const { code } = await req.json();
  const coupon = await db.coupon.findUnique({ where: { code } });
  return Response.json({ valid: Boolean(coupon) });
}
