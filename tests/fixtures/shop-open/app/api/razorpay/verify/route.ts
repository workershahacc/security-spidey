import { db } from '../../../../lib/db';

// Planted: the payment ID and signature from the browser are trusted as they are.
export async function POST(req) {
  const { razorpay_order_id, razorpay_payment_id, razorpay_signature } = await req.json();
  await db.order.update({ where: { razorpayOrderId: razorpay_order_id }, data: { status: 'paid', paymentId: razorpay_payment_id, signature: razorpay_signature } });
  return Response.json({ ok: true });
}
