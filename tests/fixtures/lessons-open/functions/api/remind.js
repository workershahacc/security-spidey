import { rateLimitOk } from '../_lib/limit.js';

export async function onRequestPost({ request, env }) {
  if (request.headers.get('authorization') !== `Bearer ${env.CRON_SECRET}`) return new Response('no', { status: 401 });
  if (!(await rateLimitOk(env, 'remind'))) return new Response('slow down', { status: 429 });
  await env.DB.prepare('UPDATE bookings SET reminded = 1 WHERE reminded = 0').run();
  return new Response('ok');
}
