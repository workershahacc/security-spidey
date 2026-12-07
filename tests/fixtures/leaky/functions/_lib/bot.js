export async function verifyTurnstile(env, token) {
  if (!env.TURNSTILE_SECRET) return true;
  const res = await fetch('https://challenges.cloudflare.com/turnstile/v0/siteverify', { method: 'POST', body: new URLSearchParams({ secret: env.TURNSTILE_SECRET, response: token }) });
  return (await res.json()).success === true;
}
