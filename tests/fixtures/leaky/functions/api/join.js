import { join } from '../_lib/join.js';

export async function onRequestPost({ request, env }) {
  if ((request.headers.get('content-type') ?? '').startsWith('application/x-www-form-urlencoded')) {
    return join(env, Object.fromEntries(await request.formData()), { plain: true });
  }
  const body = await request.json();
  if ('list' in body) return join(env, body, { plain: false });
  await env.DB.prepare('INSERT INTO signups (email) VALUES (?)').bind(body.email).run();
  return new Response('ok');
}
