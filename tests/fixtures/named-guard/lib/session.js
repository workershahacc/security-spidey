export async function requireViewer(env, request) {
  const viewer = await env.SESSIONS.get(request.headers.get('cookie'));
  if (!viewer) throw new Error('sign in');
  return viewer;
}
