export async function onRequestPost({ request, env }) {
  if (!(await env.RATE_LIMITER.limit({ key: request.headers.get('cf-connecting-ip') })).success) return new Response(null, { status: 429 });
  await env.DB.prepare('INSERT INTO hits (at) VALUES (?)').bind(Date.now()).run();
  return new Response('ok');
}
