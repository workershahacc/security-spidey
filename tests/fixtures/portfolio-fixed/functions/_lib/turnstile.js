export async function verifyTurnstile(secret, token) {
  if (!secret) return false;
  try {
    const res = await fetch('https://challenges.cloudflare.com/turnstile/v0/siteverify', { method: 'POST', body: new URLSearchParams({ secret, response: token }) });
    return (await res.json()).success === true;
  } catch {
    return false;
  }
}
