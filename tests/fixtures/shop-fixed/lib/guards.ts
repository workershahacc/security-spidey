import { getServerSession } from 'next-auth';

export async function requireAdmin() {
  const session = await getServerSession();
  if (session?.user?.role !== 'admin') throw new Response('Forbidden', { status: 403 });
  return session;
}

export async function verifyTurnstile(token, ip) {
  const secret = process.env.TURNSTILE_SECRET;
  if (!secret) return false;
  try {
    const res = await fetch('https://challenges.cloudflare.com/turnstile/v0/siteverify', { method: 'POST', body: new URLSearchParams({ secret, response: token, remoteip: ip }) });
    return (await res.json()).success === true;
  } catch {
    return false;
  }
}
