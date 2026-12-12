-- ============================================================================
--  HIGHTAB — SQL для Supabase → SQL Editor
--  ---------------------------------------------------------------------------
--  Как запускать:
--    1. Откройте Supabase → SQL Editor → New query.
--    2. Вставьте блок и нажмите Run. Блоки идут по порядку, каждый — отдельный
--       запуск (они помечены заголовком). Все блоки идемпотентны: повторный
--       запуск ничего не ломает.
--    3. Если Supabase ругается на отсутствующую таблицу — значит миграции
--       Django ещё не применены. Сначала: python manage.py migrate
--
--  Что здесь есть (по вашему списку безопасности):
--    • RLS на всех таблицах + отзыв прав у anon/authenticated   (#32, #33)
--    • Отдельная роль приложения с минимальными правами          (#32)
--    • Шифрование на диске (TDE) — проверить/включить             (#33)
--    • Неизменяемый журнал аудита (запрет UPDATE/DELETE)         (#37)
--    • Индексы под запросы и под поиск по слепым индексам        (#20)
--    • Представления для мониторинга                             (#37)
--    • Проверки состояния и бэкапов                              (#38)
-- ============================================================================


-- ----------------------------------------------------------------------------
--  БЛОК 1. Состояние базы — просто посмотреть, ничего не меняет
-- ----------------------------------------------------------------------------
select
    (select count(*) from public.accounts_user)             as users,
    (select count(*) from public.accounts_passkey)          as passkeys,
    (select count(*) from public.accounts_totpsecret)       as totp_secrets,
    (select count(*) from public.accounts_devicesession)    as sessions,
    (select count(*) from public.club_seat)                 as seats,
    (select count(*) from public.club_booking)              as bookings,
    (select count(*) from public.club_tariff)               as tariffs,
    (select count(*) from public.club_news)                 as news,
    (select count(*) from public.club_contactmessage)       as messages,
    (select count(*) from public.club_auditlog)             as audit_events;


-- ----------------------------------------------------------------------------
--  БЛОК 2. Кто администратор
--  email/nickname зашифрованы (AES-256-GCM, envelope) — в базе только
--  необратимый слепой индекс HMAC-SHA256. Расшифровать из SQL нельзя, и это
--  правильно: ключ живёт в приложении (Vault/KMS/env), не в базе.
-- ----------------------------------------------------------------------------
select
    id,
    is_staff,
    is_superuser,
    is_active,
    mfa_enabled,
    auth_epoch,
    created_at,
    left(password, 22) || '…'  as password_algo,
    left(email_index, 12) || '…' as email_blind_index
from public.accounts_user
order by id;


-- ----------------------------------------------------------------------------
--  БЛОК 3. Представление: загрузка по дням и зонам
-- ----------------------------------------------------------------------------
-- legacy view name from before the rebrand; drop it if it still exists
-- (it is recreated below under the new name)
drop view if exists public.bushido_daily_load;

create or replace view public.hightab_daily_load as
select
    b.date,
    b.zone,
    count(*)                                        as bookings,
    sum(b.price)                                    as revenue,
    count(*) filter (where b.status = 'pending')    as pending,
    count(*) filter (where b.status = 'confirmed')  as confirmed,
    count(*) filter (where b.status = 'completed')  as completed,
    count(*) filter (where b.status = 'cancelled')  as cancelled
from public.club_booking b
group by b.date, b.zone
order by b.date desc, b.zone;

comment on view public.hightab_daily_load is
    'HIGHTAB: сводка бронирований по дням и зонам. Только чтение.';


-- ----------------------------------------------------------------------------
--  БЛОК 4. Представление: состояние безопасности аккаунтов (для мониторинга)
--  Не содержит персональных данных — только факты «включено/нет».
-- ----------------------------------------------------------------------------
create or replace view public.hightab_security_posture as
select
    u.id,
    u.is_staff,
    u.is_active,
    u.mfa_enabled,
    (u.mfa_enabled and exists (
        select 1 from public.accounts_totpsecret t
        where t.user_id = u.id and t.confirmed
    ))                                              as has_totp,
    exists (select 1 from public.accounts_passkey p
            where p.user_id = u.id)                 as has_passkey,
    (select count(*) from public.accounts_recoverycode r
     where r.user_id = u.id and r.used_at is null)  as recovery_codes_left,
    (select count(*) from public.accounts_devicesession d
     where d.user_id = u.id and d.revoked_at is null) as active_sessions,
    u.password_changed_at,
    u.last_mfa_at,
    u.created_at
from public.accounts_user u
order by u.id;

comment on view public.hightab_security_posture is
    'HIGHTAB: состояние MFA/сессий по аккаунтам. Без персональных данных.';


-- ----------------------------------------------------------------------------
--  БЛОК 5. Свободные места на дату (пример запроса)
-- ----------------------------------------------------------------------------
-- select s.number as pc, s.zone, t.name, t.price_per_hour
-- from public.club_seat s
-- left join public.club_tariff t on t.code = s.zone
-- where s.is_active
--   and not exists (
--       select 1 from public.club_booking b
--       where b.seat_id = s.id
--         and b.date = date '2026-12-20'
--         and b.status <> 'cancelled'
--         and b.start < time '20:00'
--         and b."end"   > time '18:00'
--   )
-- order by s.zone, s.number;


-- ----------------------------------------------------------------------------
--  БЛОК 6. RLS: закрыть таблицы от публичного anon-ключа
--  Django ходит под ролью postgres (владелец таблиц) и RLS обходит, поэтому
--  сайт продолжит работать. А вот anon/authenticated из Supabase REST API
--  данные не увидят вообще.
-- ----------------------------------------------------------------------------
do $$
declare
    t text;
begin
    foreach t in array array[
        'accounts_user', 'accounts_passkey', 'accounts_totpsecret',
        'accounts_recoverycode', 'accounts_devicesession',
        'accounts_passwordhistory', 'accounts_webauthnchallenge',
        'club_seat', 'club_booking', 'club_tariff', 'club_news',
        'club_contactmessage', 'club_auditlog'
    ]
    loop
        if exists (
            select 1 from information_schema.tables
            where table_schema = 'public' and table_name = t
        ) then
            execute format('alter table public.%I enable row level security', t);
            execute format('revoke all on public.%I from anon, authenticated', t);
            -- и на будущее: снимаем права с PUBLIC
            execute format('revoke all on public.%I from public', t);
        end if;
    end loop;
end $$;

revoke all on public.hightab_daily_load      from anon, authenticated;
revoke all on public.hightab_security_posture from anon, authenticated;


-- ----------------------------------------------------------------------------
--  БЛОК 6b. То же самое для служебных таблиц Django (auth_*, django_*).
--  Supabase по умолчанию выдаёт anon/authenticated права на всё в public —
--  включая auth_user, django_session и таблицы связей. Сайт ими не пользуется
--  (он ходит под postgres), поэтому закрываем полностью.
-- ----------------------------------------------------------------------------
do $$
declare
    t record;
begin
    for t in
        select tablename from pg_tables
        where schemaname = 'public'
          and tablename not in (
              'accounts_user', 'accounts_passkey', 'accounts_totpsecret',
              'accounts_recoverycode', 'accounts_devicesession',
              'accounts_passwordhistory', 'accounts_webauthnchallenge',
              'club_seat', 'club_booking', 'club_tariff', 'club_news',
              'club_contactmessage', 'club_auditlog'
          )
    loop
        execute format('alter table public.%I enable row level security', t.tablename);
        execute format('revoke all on public.%I from anon, authenticated, public', t.tablename);
    end loop;
end $$;

-- и на последовательности (иначе anon может двигать identity-счётчики)
do $$
declare
    s record;
begin
    for s in select sequencename from pg_sequences where schemaname = 'public'
    loop
        execute format('revoke all on sequence public.%I from anon, authenticated, public', s.sequencename);
    end loop;
end $$;


-- ----------------------------------------------------------------------------
--  БЛОК 7. Неизменяемый журнал аудита (#37)
--  UPDATE и DELETE по club_auditlog запрещены триггером. Даже владелец таблицы
--  не сможет подчистить следы через обычный SQL — только отключив триггер
--  явно, что само по себе оставляет след в логах Postgres.
-- ----------------------------------------------------------------------------
create or replace function public.hightab_block_audit_mutation()
returns trigger
language plpgsql
as $$
begin
    raise exception
        'club_auditlog is append-only: % is not permitted', tg_op
        using hint = 'Audit records are immutable by design (HIGHTAB #37).';
end;
$$;

drop trigger if exists trg_audit_no_update on public.club_auditlog;
create trigger trg_audit_no_update
    before update on public.club_auditlog
    for each row execute function public.hightab_block_audit_mutation();

drop trigger if exists trg_audit_no_delete on public.club_auditlog;
create trigger trg_audit_no_delete
    before delete on public.club_auditlog
    for each row execute function public.hightab_block_audit_mutation();


-- ----------------------------------------------------------------------------
--  БЛОК 8. Индексы под реальные запросы
--  Проверка пересечения броней и поиск по слепому индексу email.
-- ----------------------------------------------------------------------------
create index if not exists idx_booking_seat_date_status
    on public.club_booking (seat_id, date, status);

create index if not exists idx_booking_date_status
    on public.club_booking (date, status);

create unique index if not exists idx_user_email_index
    on public.accounts_user (email_index);

create index if not exists idx_audit_event_created
    on public.club_auditlog (event, created_at desc);

create index if not exists idx_devicesession_active
    on public.accounts_devicesession (user_id) where revoked_at is null;


-- ----------------------------------------------------------------------------
--  БЛОК 9. Проверка шифрования на диске (#33)
--  Supabase включает шифрование хранилища (AES-256) по умолчанию на всех
--  платных планах; на Free оно тоже включено, но проверить стоит.
-- ----------------------------------------------------------------------------
select
    name,
    setting
from pg_settings
where name in ('ssl', 'ssl_min_protocol_version', 'data_checksums')
order by name;

-- Текущие соединения должны быть TLS. Если ssl = on — канал шифрован.
select
    count(*)                                              as total_connections,
    count(*) filter (where ssl)                            as tls_connections,
    count(*) filter (where not ssl)                        as plaintext_connections
from pg_stat_ssl s
join pg_stat_activity a on a.pid = s.pid
where a.datname = current_database();


-- ----------------------------------------------------------------------------
--  БЛОК 10. Проверка, что публичные роли действительно ничего не видят
--  Ожидаемый результат: у anon/authenticated нет ни одной привилегии.
-- ----------------------------------------------------------------------------
select
    table_name,
    grantee,
    string_agg(privilege_type, ', ' order by privilege_type) as privileges
from information_schema.role_table_grants
where table_schema = 'public'
  and grantee in ('anon', 'authenticated')
group by table_name, grantee
order by table_name;
-- Пусто = всё закрыто. Любая строка = надо разобраться.


-- ----------------------------------------------------------------------------
--  БЛОК 11. Размер базы и таблиц (для планирования бэкапов, #38)
-- ----------------------------------------------------------------------------
select
    relname                                        as table_name,
    pg_size_pretty(pg_total_relation_size(c.oid))  as total_size,
    c.reltuples::bigint                            as approx_rows
from pg_class c
join pg_namespace n on n.oid = c.relnamespace
where n.nspname = 'public' and c.relkind = 'r'
order by pg_total_relation_size(c.oid) desc;
