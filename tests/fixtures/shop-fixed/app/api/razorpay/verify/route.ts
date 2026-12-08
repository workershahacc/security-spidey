import { validatePaymentVerification } from 'razorpay/dist/utils/razorpay-utils';
import { db } from '../../../../lib/db';

export async function POST(req) {
  const { razorpay_order_id, razorpay_payment_id, razorpay_signature } = await req.json();
  const order = await db.order.findUnique({ where: { razorpayOrderId: razorpay_order_id } });
  const genuine = order && validatePaymentVerification({ order_id: order.razorpayOrderId, payment_id: razorpay_payment_id }, razorpay_signature, process.env.RAZORPAY_KEY_SECRET);
  if (!genuine) return new Response('Invalid payment', { status: 400 });
  await db.order.update({ where: { id: order.id }, data: { status: 'paid', paymentId: razorpay_payment_id } });
  return Response.json({ ok: true });
}
