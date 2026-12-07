import { slug } from '../_lib/helpers.js';

export async function onRequestPost({ request, env }) {
  const { title } = await request.json();
  await env.DB.prepare('INSERT INTO notes (slug) VALUES (?)').bind(slug(title)).run();
  return new Response('ok');
}
