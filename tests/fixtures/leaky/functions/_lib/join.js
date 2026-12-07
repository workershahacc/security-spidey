import { verifyTurnstile } from './bot.js';

export async function join(env, body, { plain }) {
  if (!plain) {
    if (!(await verifyTurnstile(env, body.token))) return new Response('no', { status: 400 });
  }
  await env.DB.prepare('INSERT INTO signups (email) VALUES (?)').bind(body.email).run();
  await fetch('https://api.resend.com/emails', { method: 'POST' });
  return new Response('ok');
}
