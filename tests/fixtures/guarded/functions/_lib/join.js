import { verifyTurnstile } from './bot.js';

export async function join(env, body) {
  if (!(await verifyTurnstile(env.TURNSTILE_SECRET, body.token))) return new Response('no', { status: 400 });
  await env.DB.prepare('INSERT INTO signups (email) VALUES (?)').bind(body.email).run();
  return new Response('ok');
}
