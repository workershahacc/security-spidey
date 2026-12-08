create table public.profiles (
  id uuid primary key references auth.users,
  display_name text
);
alter table public.profiles enable row level security;
create policy "own profile" on public.profiles for update to authenticated using (auth.uid() = id) with check (auth.uid() = id);

-- Roles live where users cannot write.
create table public.user_roles (user_id uuid primary key references auth.users, role text not null);
alter table public.user_roles enable row level security;
create policy "read own role" on public.user_roles for select to authenticated using (auth.uid() = user_id);

create view public.member_names with (security_invoker = true) as select id, display_name from public.profiles;

insert into storage.buckets (id, name, public) values ('documents', 'documents', false);
