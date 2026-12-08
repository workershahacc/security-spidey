import Stripe from 'stripe';

const stripe = new Stripe(process.env.STRIPE_SECRET_KEY);

// Shows the status the provider reports. The order itself is marked paid by the webhook.
export default async function Success({ searchParams }) {
  const session = await stripe.checkout.sessions.retrieve(searchParams.session_id);
  return <p>{session.payment_status === 'paid' ? 'Thank you!' : 'Payment pending.'}</p>;
}
