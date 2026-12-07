import { join } from '../_lib/join.js';

export async function onRequestPost({ request, env }) {
  return join(env, await request.json());
}
