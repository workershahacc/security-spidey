export async function onRequestPost({ request, env }) {
  const { text, email } = await request.json();
  await env.DB.prepare('INSERT INTO comments (body) VALUES (?)').bind(text).run();
  await fetch('https://api.resend.com/emails', { method: 'POST', body: JSON.stringify({ to: email }) });
  return new Response('ok');
}
