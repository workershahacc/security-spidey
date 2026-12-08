import { verifyTurnstile } from '../_lib/turnstile.js';

const escapeText = (s) => String(s).replace(/[<>&"']/g, '').slice(0, 2000);

// The message goes only to the owner, as plain text, after a server-verified bot check.
export async function onRequestPost({ request, env }) {
  if ((request.headers.get('content-type') ?? '') !== 'application/json') return new Response('JSON only', { status: 415 });
  const { name, message, token } = await request.json();
  if (!(await verifyTurnstile(env.TURNSTILE_SECRET, token))) return new Response('Bot check failed', { status: 403 });
  await fetch('https://api.resend.com/emails', {
    method: 'POST',
    headers: { authorization: `Bearer ${env.RESEND_API_KEY}`, 'content-type': 'application/json' },
    body: JSON.stringify({ from: 'site@example.com', to: env.OWNER_EMAIL, subject: 'New message from the site', text: `From ${escapeText(name)}:\n\n${escapeText(message)}` }),
  });
  return new Response('ok');
}
