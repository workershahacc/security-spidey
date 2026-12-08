import { createClient } from 'npm:@supabase/supabase-js@2.80.0';

// The service key stays on the server, and the caller must be an admin.
Deno.serve(async (req) => {
  const admin = createClient(Deno.env.get('SUPABASE_URL'), Deno.env.get('SUPABASE_SERVICE_ROLE_KEY'));
  const { data } = await admin.auth.getUser(req.headers.get('Authorization')?.replace('Bearer ', ''));
  if (!data.user) return new Response('Sign in', { status: 401 });
  const { data: role } = await admin.from('user_roles').select('role').eq('user_id', data.user.id).single();
  if (role?.role !== 'admin') return new Response('Forbidden', { status: 403 });
  const { count } = await admin.from('profiles').select('*', { count: 'exact', head: true });
  return Response.json({ members: count });
});
