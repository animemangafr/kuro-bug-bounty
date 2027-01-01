create table public.scan_history (
    id bigint generated always as identity primary key,
    user_id uuid not null references auth.users(id) on delete cascade,
    report jsonb not null,
    created_at timestamptz default now()
);

alter table public.scan_history enable row level security;

create policy "Lire son historique"
on public.scan_history for select
to authenticated
using (auth.uid() = user_id);

create policy "Enregistrer ses analyses"
on public.scan_history for insert
to authenticated
with check (auth.uid() = user_id);

create policy "Supprimer son historique"
on public.scan_history for delete
to authenticated
using (auth.uid() = user_id);
