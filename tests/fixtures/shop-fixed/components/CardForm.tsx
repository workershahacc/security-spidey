'use client';
import { PaymentElement } from '@stripe/react-stripe-js';

// Card fields live in Stripe's own frame; the site never sees the number.
export function CardForm({ onPay }) {
  return (
    <form onSubmit={onPay}>
      <PaymentElement />
      <button>Pay</button>
    </form>
  );
}
