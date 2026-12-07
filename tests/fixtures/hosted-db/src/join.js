export const join = (supabase, email) => supabase.auth.signInWithOtp({ email });
