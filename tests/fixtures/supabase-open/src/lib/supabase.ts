import { createClient } from '@supabase/supabase-js';

// Planted: the service role key is a VITE_ variable, so it ships in the bundle.
export const supabase = createClient(import.meta.env.VITE_SUPABASE_URL, import.meta.env.VITE_SUPABASE_SERVICE_ROLE_KEY);
