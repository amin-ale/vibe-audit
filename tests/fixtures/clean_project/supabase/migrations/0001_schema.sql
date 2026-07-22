create table public.profiles (
    id uuid primary key default gen_random_uuid(),
    user_id uuid not null references auth.users (id),
    full_name text
);

create table public.messages (
    id bigserial primary key,
    author uuid not null references auth.users (id),
    body text not null,
    created_at timestamptz default now()
);

alter table public.profiles enable row level security;
alter table public.messages enable row level security;

create policy "profiles are self readable"
    on public.profiles
    for select
    using (auth.uid() = user_id);

create policy "messages readable by author"
    on public.messages
    for select
    using (auth.uid() = author);

insert into storage.buckets (id, name, public)
values ('avatars', 'avatars', false);

create policy "avatar owners read own files"
    on storage.objects
    for select
    using (auth.uid() = owner);
