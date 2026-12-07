export async function onRequestPost({ request, env }) {
  if (request.headers.get('origin') !== env.APP_ORIGIN) return new Response('no', { status: 403 });
  await env.DB.prepare('INSERT INTO notes (text) VALUES (?)').bind(await request.text()).run();
  return new Response('ok');
}
