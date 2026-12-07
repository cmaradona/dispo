-- Jimbu Dispositionsmonitor – Online-Daten (Supabase)
-- Alle Tabellen sind gesperrt (RLS ohne Regeln). Zugriff nur über jd_api() mit PIN.

create extension if not exists pgcrypto with schema extensions;

create table if not exists public.jd_settings (key text primary key, value text);
create table if not exists public.jd_entries (
  id text primary key, date date not null, from_t text not null, dur int not null,
  people jsonb not null default '[]', type text not null, note text default '',
  created_at timestamptz default now());
create table if not exists public.jd_absent (date date not null, key text not null, primary key (date, key));
create table if not exists public.jd_people (key text primary key, name text not null, seen_at timestamptz default now());
create table if not exists public.jd_hidden (key text primary key);
create table if not exists public.jd_screen (id int primary key default 1, img text, at timestamptz);
create table if not exists public.jd_commands (id bigserial primary key, cmd text not null, arg jsonb, at timestamptz default now());
create table if not exists public.jd_fail (at timestamptz default now());

alter table public.jd_settings enable row level security;
alter table public.jd_entries  enable row level security;
alter table public.jd_absent   enable row level security;
alter table public.jd_people   enable row level security;
alter table public.jd_hidden   enable row level security;
alter table public.jd_screen   enable row level security;
alter table public.jd_commands enable row level security;
alter table public.jd_fail     enable row level security;

insert into public.jd_hidden(key) values ('jeremyziron') on conflict do nothing;

-- PIN setzen (nur im SQL-Editor möglich, nicht übers Internet)
create or replace function public.jd_set_pin(p_pin text) returns text
language plpgsql security definer set search_path = public, extensions as $$
begin
  if length(coalesce(p_pin, '')) < 4 then raise exception 'PIN muss mindestens 4 Zeichen haben'; end if;
  insert into jd_settings(key, value) values ('pin_hash', extensions.crypt(p_pin, extensions.gen_salt('bf')))
  on conflict (key) do update set value = excluded.value;
  delete from jd_fail where at is not null;
  return 'PIN gesetzt';
end $$;
revoke all on function public.jd_set_pin(text) from public, anon, authenticated;

-- Aktueller Stand für Dashboard und Fernseher
create or replace function public.jd_state() returns jsonb
language sql security definer set search_path = public as $$
  select jsonb_build_object(
    'people',  coalesce((select jsonb_agg(jsonb_build_object('key', key, 'name', name) order by name) from jd_people), '[]'),
    'hidden',  coalesce((select jsonb_agg(key) from jd_hidden), '[]'),
    'entries', coalesce((select jsonb_agg(jsonb_build_object('id', id, 'date', date, 'from', from_t, 'dur', dur,
                         'people', people, 'type', type, 'note', note) order by date, from_t)
                         from jd_entries where date >= current_date - 35), '[]'),
    'absent',  coalesce((select jsonb_object_agg(d, ks) from (select date::text d, jsonb_agg(key) ks from jd_absent
                         where date >= current_date - 35 group by date) x), '{}'),
    'weekOffset', coalesce((select value::int from jd_settings where key = 'week_offset'), 0),
    'screenAt', (select at from jd_screen where id = 1),
    'tvSeen',   (select value from jd_settings where key = 'tv_seen'));
$$;
revoke all on function public.jd_state() from public, anon, authenticated;

-- Einzige öffentliche Schnittstelle: jd_api(PIN, Aktion, Daten)
create or replace function public.jd_api(p_pin text, p_action text, p_data jsonb default '{}') returns jsonb
language plpgsql security definer set search_path = public, extensions as $$
declare h text; t text; cmds jsonb; p jsonb;
begin
  -- Schutz gegen Durchprobieren: mehr als 20 Fehlversuche in 10 Minuten → gesperrt
  if (select count(*) from jd_fail where at > now() - interval '10 minutes') > 20 then
    return jsonb_build_object('error', 'Zu viele falsche PINs – bitte 10 Minuten warten');
  end if;
  select value into h from jd_settings where key = 'pin_hash';
  if h is null or extensions.crypt(coalesce(p_pin, ''), h) <> h then
    insert into jd_fail default values;
    delete from jd_fail where at < now() - interval '1 day';
    return jsonb_build_object('error', 'PIN falsch');   -- kein raise, sonst würde der Fehlversuch nicht gezählt
  end if;

  if p_action = 'state' then
    return jd_state();

  elsif p_action = 'screen' then
    return jsonb_build_object('img', (select img from jd_screen where id = 1), 'at', (select at from jd_screen where id = 1));

  elsif p_action = 'add' then
    t := p_data->>'type';
    if t not in ('Zulassung', 'Bahnhof-Fahrt', 'Werkstatt', 'Übergabe Neufahrzeug', 'Sonstiges') then raise exception 'Bitte eine Art auswählen'; end if;
    if jsonb_array_length(coalesce(p_data->'people', '[]')) = 0 then raise exception 'Bitte mindestens eine Person auswählen'; end if;
    if (p_data->>'from') !~ '^\d{2}:\d{2}$' then raise exception 'Uhrzeit fehlt'; end if;
    insert into jd_entries(id, date, from_t, dur, people, type, note)
    values ('e' || floor(extract(epoch from clock_timestamp()) * 1000)::bigint, (p_data->>'date')::date, p_data->>'from',
            greatest(15, least(720, coalesce((p_data->>'dur')::int, 60))), p_data->'people', t, left(coalesce(p_data->>'note', ''), 60));
    return jd_state();

  elsif p_action = 'delete' then
    delete from jd_entries where id = p_data->>'id';
    return jd_state();

  elsif p_action = 'absent' then
    if (p_data->>'absent')::boolean then
      insert into jd_absent(date, key) values ((p_data->>'date')::date, p_data->>'key') on conflict do nothing;
    else
      delete from jd_absent where date = (p_data->>'date')::date and key = p_data->>'key';
    end if;
    return jd_state();

  elsif p_action = 'hidden' then
    if (p_data->>'hidden')::boolean then
      insert into jd_hidden(key) values (p_data->>'key') on conflict do nothing;
    else
      delete from jd_hidden where key = p_data->>'key';
    end if;
    return jd_state();

  elsif p_action = 'week' then
    insert into jd_settings(key, value) values ('week_offset', greatest(-4, least(1, coalesce((p_data->>'offset')::int, 0)))::text)
    on conflict (key) do update set value = excluded.value;
    return jd_state();

  elsif p_action = 'reload' then
    insert into jd_commands(cmd) values ('reload');
    return jsonb_build_object('ok', true);

  elsif p_action = 'tv_sync' then
    -- Fernseher meldet Mitarbeiter (und ab und zu ein Bild) und holt Stand + Befehle
    for p in select * from jsonb_array_elements(coalesce(p_data->'people', '[]')) loop
      insert into jd_people(key, name, seen_at) values (p->>'key', p->>'name', now())
      on conflict (key) do update set name = excluded.name, seen_at = now();
    end loop;
    if p_data ? 'screen' then
      insert into jd_screen(id, img, at) values (1, p_data->>'screen', now())
      on conflict (id) do update set img = excluded.img, at = now();
    end if;
    insert into jd_settings(key, value) values ('tv_seen', now()::text) on conflict (key) do update set value = excluded.value;
    select coalesce(jsonb_agg(cmd order by id), '[]') into cmds from jd_commands;
    delete from jd_commands where id is not null;   -- Supabase erlaubt übers Internet kein DELETE ohne WHERE
    delete from jd_entries where date < current_date - 35;
    delete from jd_absent where date < current_date - 35;
    return jd_state() || jsonb_build_object('commands', cmds);
  end if;

  raise exception 'Unbekannte Aktion';
end $$;
revoke all on function public.jd_api(text, text, jsonb) from public;
grant execute on function public.jd_api(text, text, jsonb) to anon, authenticated;

-- PIN festlegen: unten in der Zeile 'HIER-PIN' ersetzen und nur diese Zeile ausführen
-- select public.jd_set_pin('HIER-PIN');
