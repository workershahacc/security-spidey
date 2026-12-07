export async function onRequestPost({ request, env }) {
  await env.DB.prepare('INSERT INTO messages (body) VALUES (?)').bind(await request.text()).run();
  return new Response('ok');
}
