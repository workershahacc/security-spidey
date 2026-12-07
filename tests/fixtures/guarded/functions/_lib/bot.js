export async function verifyTurnstile(secret, token) {
  const res = await fetch('https://challenges.cloudflare.com/turnstile/v0/siteverify', { method: 'POST', body: new URLSearchParams({ secret, response: token }) });
  return (await res.json()).success === true;
}
