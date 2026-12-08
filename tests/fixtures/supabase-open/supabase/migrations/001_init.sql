create table public.profiles (
  id uuid primary key references auth.users,
  display_name text,
  role text default 'member'
);
alter table public.profiles enable row level security;

-- Planted: users may update their own row, and the row holds their role.
create policy "own profile" on public.profiles for update to authenticated using (auth.uid() = id);

-- Planted: a view that skips row security, exposing every user's email.
create view public.member_emails as select id, email from auth.users;

-- Planted: a public bucket for documents.
insert into storage.buckets (id, name, public) values ('documents', 'documents', true);
