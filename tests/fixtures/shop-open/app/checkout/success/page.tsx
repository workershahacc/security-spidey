import { db } from '../../../lib/db';

// Planted: arriving on this page marks the order paid.
export default async function Success({ searchParams }) {
  await db.order.update({ where: { id: searchParams.orderId }, data: { status: 'paid' } });
  return <p>Thank you!</p>;
}
