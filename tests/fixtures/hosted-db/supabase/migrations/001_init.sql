create table public.notes (id int, owner uuid, text text);
create table if not exists public.forgotten (id int, text text);
alter table public.notes enable row level security;

create policy "owners add to their own list" on public.notes
  for insert with check (auth.uid() = owner);
create policy "service can write" on public.notes
  for insert with check (true);
create policy "members add" on public.notes
  for insert to authenticated with check (true);
create policy "old open rule" on public.notes for delete using (true);
drop policy if exists "old open rule" on public.notes;

create or replace function public.leave_message(p_text text)
returns void language plpgsql security definer as $$
begin
  insert into public.notes (text) values (p_text);
end $$;

create or replace function public.rename_note(p_id int, p_text text)
returns void language plpgsql security definer as $$
begin
  if auth.uid() is null then raise exception 'sign in'; end if;
  update public.notes set text = p_text where id = p_id;
end $$;

grant execute on function public.leave_message(text)
  to anon, authenticated;
