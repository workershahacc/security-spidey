import { serve } from 'https://deno.land/std@0.168.0/http/server.ts';

serve(async (req) => {
  const { text } = await req.json();
  await db.from('notes').insert({ text });
  return new Response('ok');
});
