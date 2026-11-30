-- Run once in a fresh Supabase project's SQL Editor. No customer data belongs here.
-- Staff accounts are created in Auth > Users by the administrator, with public signup disabled.
create table public.academy_profiles (
  id uuid primary key references auth.users(id) on delete cascade,
  display_name text not null check (char_length(display_name) between 1 and 80),
  role text not null default 'learner' check(role in ('learner','admin'))
);
create table public.academy_progress (
  user_id uuid not null references public.academy_profiles(id) on delete cascade,
  lesson_id integer not null check(lesson_id between 1 and 23),
  best_score integer not null check(best_score between 0 and 100),
  passed boolean not null default false,
  last_answer text not null check(char_length(last_answer)<=1500),
  updated_at timestamptz not null default now(),
  primary key(user_id,lesson_id)
);
create table public.academy_attempts (
  id uuid primary key,
  user_id uuid not null references public.academy_profiles(id) on delete cascade,
  lesson_id integer not null check(lesson_id between 1 and 23),
  answer text not null check(char_length(answer) between 1 and 1500),
  choices jsonb not null,
  score integer not null check(score between 0 and 100),
  created_at timestamptz not null default now()
);
create table public.academy_reviews (
  attempt_id uuid primary key references public.academy_attempts(id) on delete cascade,
  reviewer_id uuid not null references public.academy_profiles(id),
  score integer not null check(score between 0 and 100),
  feedback text not null check(char_length(feedback) between 1 and 1500),
  updated_at timestamptz not null default now()
);
create index academy_attempts_user on public.academy_attempts(user_id,created_at desc);
create or replace function public.academy_is_admin() returns boolean
language sql stable security definer set search_path = '' as $$
  select exists(select 1 from public.academy_profiles where id=(select auth.uid()) and role='admin');
$$;
revoke all on function public.academy_is_admin() from public;
grant execute on function public.academy_is_admin() to authenticated;
-- Exposes only approved display alias and training XP to signed-in enrolled staff.
create or replace function public.academy_leaderboard() returns table(display_name text,xp bigint)
language sql stable security definer set search_path='' as $$
 select p.display_name, count(g.lesson_id) filter(where g.passed)*100 as xp
 from public.academy_profiles p left join public.academy_progress g on p.id=g.user_id
 where p.role='learner' and exists(select 1 from public.academy_profiles me where me.id=(select auth.uid()))
 group by p.id,p.display_name order by xp desc,p.display_name;
$$;
revoke all on function public.academy_leaderboard() from public;
grant execute on function public.academy_leaderboard() to authenticated;
alter table public.academy_profiles enable row level security;
alter table public.academy_progress enable row level security;
alter table public.academy_attempts enable row level security;
alter table public.academy_reviews enable row level security;
revoke all on public.academy_profiles,public.academy_progress,public.academy_attempts,public.academy_reviews from anon,authenticated;
grant select on public.academy_profiles to authenticated;
grant select,insert,update on public.academy_progress to authenticated;
grant select,insert on public.academy_attempts to authenticated;
grant select,insert,update on public.academy_reviews to authenticated;
create policy profile_read on public.academy_profiles for select to authenticated using (id=(select auth.uid()) or (select public.academy_is_admin()));
create policy progress_read on public.academy_progress for select to authenticated using (user_id=(select auth.uid()) or (select public.academy_is_admin()));
create policy progress_insert on public.academy_progress for insert to authenticated with check(user_id=(select auth.uid()));
create policy progress_update on public.academy_progress for update to authenticated using(user_id=(select auth.uid())) with check(user_id=(select auth.uid()));
create policy attempt_read on public.academy_attempts for select to authenticated using (user_id=(select auth.uid()) or (select public.academy_is_admin()));
create policy attempt_insert on public.academy_attempts for insert to authenticated with check(user_id=(select auth.uid()));
create policy review_read on public.academy_reviews for select to authenticated using ((select public.academy_is_admin()) or exists(select 1 from public.academy_attempts a where a.id=attempt_id and a.user_id=(select auth.uid())));
create policy review_insert on public.academy_reviews for insert to authenticated with check((select public.academy_is_admin()) and reviewer_id=(select auth.uid()));
create policy review_update on public.academy_reviews for update to authenticated using((select public.academy_is_admin())) with check((select public.academy_is_admin()) and reviewer_id=(select auth.uid()));
-- After creating each Auth user, insert their exact UUID and a display alias via SQL Editor:
-- insert into public.academy_profiles(id,display_name,role) values ('AUTH-USER-UUID','المشرفة','admin');
-- insert into public.academy_profiles(id,display_name,role) values ('AUTH-USER-UUID','متدربة 1','learner');
-- Do not grant profile updates to learners. Quiz scores are formative, client-reported, NOT secure exam scores.
