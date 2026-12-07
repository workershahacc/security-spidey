export async function onRequestPost({ request, env }) {
  if (request.headers.get('x-cron-secret') !== env.CRON_SECRET) return new Response('no', { status: 403 });
  await env.DB.prepare('DELETE FROM notes WHERE old = 1').run();
  return new Response('ok');
}
