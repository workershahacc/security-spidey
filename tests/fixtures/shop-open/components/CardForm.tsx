'use client';

// Planted: card numbers typed into the site's own form.
export function CardForm({ onPay }) {
  return (
    <form onSubmit={onPay}>
      <input name="cardNumber" autoComplete="cc-number" />
      <input name="cvc" autoComplete="cc-csc" />
      <button>Pay</button>
    </form>
  );
}
