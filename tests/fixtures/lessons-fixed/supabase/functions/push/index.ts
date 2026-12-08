import webpush from 'npm:web-push@3.6.7';

Deno.serve(async (req) => {
  if (req.headers.get('authorization') !== `Bearer ${Deno.env.get('CRON_SECRET')}`) return new Response('no', { status: 401 });
  await webpush.sendNotification(await req.json(), 'hello');
  return new Response('ok');
});
