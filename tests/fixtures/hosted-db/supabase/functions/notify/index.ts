import { serve } from 'https://deno.land/std@0.168.0/http/server.ts';

serve(async (req) => {
  const body = await req.json();
  if (body.type === 'reply') {
    const { data } = await client.auth.getUser(req.headers.get('Authorization'));
    if (!data.user) return new Response('no', { status: 401 });
  }
  await fetch('https://api.resend.com/emails', { method: 'POST', body: JSON.stringify(body) });
  return new Response('ok');
});
