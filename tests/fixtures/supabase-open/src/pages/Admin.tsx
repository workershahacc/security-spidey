import { supabase } from '../lib/supabase';

// The admin check exists only in the screen; the database must refuse too (traced by hand).
export function Admin({ profile }) {
  if (profile.role !== 'admin') return <p>Not allowed</p>;
  return <button onClick={() => supabase.from('profiles').delete().neq('id', '')}>Delete everyone</button>;
}
