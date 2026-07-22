create table public.profiles (
    id uuid primary key default gen_random_uuid(),
    user_id uuid not null,
    full_name text,
    stripe_customer_id text
);

create table public.messages (
    id bigserial primary key,
    author uuid not null,
    body text not null,
    created_at timestamptz default now()
);

alter table public.messages enable row level security;

create policy "messages are readable by everyone"
    on public.messages
    for select
    using (true);

insert into storage.buckets (id, name, public)
values ('avatars', 'avatars', true);

create policy "public avatar access"
    on storage.objects
    for select
    using (true);
