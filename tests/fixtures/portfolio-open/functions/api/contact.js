// Planted: no bot check, the visitor chooses who gets the mail, and their text goes into it.
export async function onRequestPost({ request, env }) {
  const { name, email, message } = await request.json();
  await fetch('https://api.resend.com/emails', {
    method: 'POST',
    headers: { authorization: `Bearer ${env.RESEND_API_KEY}`, 'content-type': 'application/json' },
    body: JSON.stringify({ from: 'hello@example.com', to: email, subject: 'Thanks for writing', html: `<p>Hi ${name}, you said: ${message}</p>` }),
  });
  return new Response('ok');
}
