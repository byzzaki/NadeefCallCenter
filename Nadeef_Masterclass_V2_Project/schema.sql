-- Run once, in Supabase SQL Editor. New v2 tables; does not modify v1 history.
create table public.mc_profiles (
 id uuid primary key references auth.users(id) on delete cascade,
 display_name text not null check(char_length(display_name) between 1 and 80),
 role text not null default 'learner' check(role in ('learner','admin'))
);
create table public.mc_attempts (
 id uuid primary key default gen_random_uuid(),
 user_id uuid not null references public.mc_profiles(id) on delete cascade,
 stage integer not null check(stage between 1 and 9),
 choices jsonb not null,
 score integer not null check(score between 0 and 100),
 created_at timestamptz not null default now()
);
create index mc_attempts_user_stage on public.mc_attempts(user_id,stage,created_at desc);
create function public.mc_is_admin() returns boolean language sql stable security definer set search_path='' as $$
 select exists(select 1 from public.mc_profiles where id=(select auth.uid()) and role='admin');
$$;
revoke all on function public.mc_is_admin() from public;
grant execute on function public.mc_is_admin() to authenticated;
alter table public.mc_profiles enable row level security;
alter table public.mc_attempts enable row level security;
revoke all on public.mc_profiles, public.mc_attempts from anon, authenticated;
grant select on public.mc_profiles, public.mc_attempts to authenticated;
create policy mc_profile_read on public.mc_profiles for select to authenticated using(id=(select auth.uid()) or (select public.mc_is_admin()));
create policy mc_attempt_read on public.mc_attempts for select to authenticated using(user_id=(select auth.uid()) or (select public.mc_is_admin()));
create function public.mc_leaderboard() returns table(display_name text,xp bigint) language sql stable security definer set search_path='' as $$
 select p.display_name, count(distinct a.stage) filter (where a.score>=80)*100 as xp
 from public.mc_profiles p left join public.mc_attempts a on a.user_id=p.id
 where p.role='learner' and exists(select 1 from public.mc_profiles me where me.id=(select auth.uid()))
 group by p.id,p.display_name order by xp desc,p.display_name;
$$;
revoke all on function public.mc_leaderboard() from public;
grant execute on function public.mc_leaderboard() to authenticated;
-- Grading is performed here. Direct writes from learners are not granted.
create function public.mc_submit(p_stage integer,p_choices jsonb) returns public.mc_attempts language plpgsql security definer set search_path='' as $$
declare u uuid := auth.uid(); k jsonb; n int; i int; hits int:=0; a public.mc_attempts;
begin
 if u is null or not exists(select 1 from public.mc_profiles p where p.id=u) then raise exception 'Account not enrolled'; end if;
 if p_stage is null or p_stage not between 1 and 9 then raise exception 'Invalid stage'; end if;
 if p_stage>1 and not exists(select 1 from public.mc_attempts x where x.user_id=u and x.stage=p_stage-1 and x.score>=80) then raise exception 'Stage locked'; end if;
 k := '[[0,1,2,0,1,2],[0,1,2,0,1,1],[0,1,0,0,1,1],[1,0,1,1,1,0],[0,1,2,1,3,0],[1,1,2,0,1,2],[0,1,1,1,1,0],[0,0,0,1,0,1],[1,0,1,1,0,1,0,2]]'::jsonb -> (p_stage-1); n:=jsonb_array_length(k);
 if p_choices is null or jsonb_typeof(p_choices)<>'array' then raise exception 'Invalid choices'; end if;
 if jsonb_array_length(p_choices)<>n then raise exception 'Incomplete attempt'; end if;
 for i in 0..n-1 loop
  if jsonb_typeof(p_choices->i)<>'number' or (p_choices->>i) !~ '^[0-3]$' then raise exception 'Invalid choice'; end if;
  if p_choices->i=k->i then hits:=hits+1; end if;
 end loop;
 insert into public.mc_attempts(user_id,stage,choices,score) values(u,p_stage,p_choices,round(100.0*hits/n)::int) returning * into a;
 return a;
end;
$$;
revoke all on function public.mc_submit(integer,jsonb) from public;
grant execute on function public.mc_submit(integer,jsonb) to authenticated;
-- Enroll users created in Authentication > Users:
-- insert into public.mc_profiles(id,display_name,role) values ('AUTH-UUID','اسم العرض','learner');
-- For supervisor use role 'admin'. Disable public sign-up. Keep secrets out of GitHub.
