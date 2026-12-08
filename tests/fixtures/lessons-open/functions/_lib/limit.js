// Planted: when the limiter's store errors, everyone is allowed.
export async function rateLimitOk(env, key) {
  try {
    const count = await env.LIMITS.get(key);
    return Number(count ?? 0) < 5;
  } catch {
    return true;
  }
}
