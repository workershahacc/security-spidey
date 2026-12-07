export async function onRequest({ request, env }) {
  if (request.method !== 'GET') return new Response(null, { status: 405 });
  await env.DB.prepare('UPDATE holds SET lapsed = 1').run();
  return new Response('[]');
}
