// Planted: no version, so the next deploy can pull a release that fails to start.
import webpush from 'npm:web-push';

Deno.serve(async (req) => {
  if (req.headers.get('authorization') !== `Bearer ${Deno.env.get('CRON_SECRET')}`) return new Response('no', { status: 401 });
  await webpush.sendNotification(await req.json(), 'hello');
  return new Response('ok');
});
