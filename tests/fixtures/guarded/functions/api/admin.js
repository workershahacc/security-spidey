export async function onRequestPost({ request, env }) {
  if (request.headers.get('authorization') !== `Bearer ${env.ADMIN_TOKEN}`) return new Response(null, { status: 401 });
  await env.DB.prepare('DELETE FROM signups').run();
  return new Response('ok');
}
