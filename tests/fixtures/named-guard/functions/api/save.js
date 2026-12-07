import { requireViewer } from '../../lib/session.js';

export async function onRequestPost({ request, env }) {
  const viewer = await requireViewer(env, request);
  await env.DB.prepare('INSERT INTO notes (owner) VALUES (?)').bind(viewer.id).run();
  return new Response('ok');
}
