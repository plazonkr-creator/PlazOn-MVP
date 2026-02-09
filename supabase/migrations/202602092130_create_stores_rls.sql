/*
[PlazOn MVP][B3][SECURITY-CRITICAL]
stores 테이블 + owner_id 기반 RLS

보안 목표
- RLS를 통해 "본인 소유 매장만" CRUD 가능
- store_id를 알아도 타 사용자 데이터 접근 불가 (DB 레벨 강제)
- 서비스 롤 키 없이도(클라이언트 anon 접근) 안전하도록 설계

주의
- 실제 운영에서는 Supabase 정책과 함께 API/프론트에서도 입력 검증을 하되,
  최종 보안은 반드시 이 RLS가 담당해야 합니다.
*/

-- 1) 확장: uuid 생성에 필요할 수 있음 (Supabase 환경에 따라 이미 설치되어 있을 수 있음)
create extension if not exists "pgcrypto";

-- 2) stores 테이블 생성
create table if not exists public.stores (
  id uuid primary key default gen_random_uuid(),

  -- owner_id는 인증 사용자(auth.users)의 id를 참조
  -- Supabase에서는 auth 스키마에 users 테이블이 존재합니다.
  owner_id uuid not null references auth.users(id) on delete cascade,

  name text not null,
  address text not null,
  phone text,
  hours text,

  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);

-- 3) 성능 인덱스
create index if not exists idx_stores_owner_id on public.stores(owner_id);

-- 4) updated_at 자동 갱신 트리거
create or replace function public.set_updated_at()
returns trigger
language plpgsql
as $$
begin
  new.updated_at = now();
  return new;
end;
$$;

drop trigger if exists trg_stores_set_updated_at on public.stores;

create trigger trg_stores_set_updated_at
before update on public.stores
for each row
execute function public.set_updated_at();

-- 5) RLS 활성화
alter table public.stores enable row level security;

-- 6) 기존 정책이 있으면 제거(재실행 안정성)
drop policy if exists "stores_select_own" on public.stores;
drop policy if exists "stores_insert_own" on public.stores;
drop policy if exists "stores_update_own" on public.stores;
drop policy if exists "stores_delete_own" on public.stores;

-- 7) 정책: 본인(owner_id = auth.uid()) 데이터만 접근
-- SELECT
create policy "stores_select_own"
on public.stores
for select
using (owner_id = auth.uid());

-- INSERT
create policy "stores_insert_own"
on public.stores
for insert
with check (owner_id = auth.uid());

-- UPDATE
create policy "stores_update_own"
on public.stores
for update
using (owner_id = auth.uid())
with check (owner_id = auth.uid());

-- DELETE
create policy "stores_delete_own"
on public.stores
for delete
using (owner_id = auth.uid());

/*
[검증 절차(중요)]
아래는 "타 사용자 접근 불가"를 확인하기 위한 수동 테스트 체크리스트입니다.
Supabase SQL Editor 또는 앱에서 2개 사용자(A/B)를 만들어 검증하십시오.

1) 사용자 A로 로그인
- stores에 1개 insert (owner_id는 A의 auth.uid())
- 결과로 store_id 확보

2) 사용자 B로 로그인
- 동일 store_id를 조회 시도: 조회 결과 0건이어야 함
- 동일 store_id를 update/delete 시도: 권한 오류가 나야 함

3) 다시 사용자 A로 로그인
- 해당 store_id 조회/수정/삭제가 정상 동작해야 함

[중요 보안 포인트]
- INSERT에서 owner_id를 auth.uid()와 다르게 넣으면 정책에 의해 실패해야 정상입니다.
- 즉, 클라이언트가 owner_id를 임의로 바꿔도 통과하면 안 됩니다.
*/

