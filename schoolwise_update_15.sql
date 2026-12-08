-- Schoolwise update 15: school information, bank details, traceable money, approved expenses, staff-only notices.
-- Run this whole file once in the Supabase SQL Editor, after updates 10 to 14.
-- Existing payments, expenses and notices keep working. Old expenses count as approved.

-- ============ 1. SCHOOL INFORMATION AND BANK DETAILS ============
alter table schools add column if not exists info text;      -- written by the headmaster; shown to parents and to applicants
alter table schools drop constraint if exists schools_info_len;
alter table schools add constraint schools_info_len check (info is null or length(info) <= 3000);

create table if not exists school_bank (
  school_id uuid primary key references schools(id) on delete cascade,
  bank_name text, account_name text, account_number text, branch text, pay_note text,
  updated_at timestamptz not null default now(), updated_by uuid
);
alter table school_bank enable row level security;
drop policy if exists sbank_read on school_bank;
create policy sbank_read on school_bank for select to authenticated using (is_admin(school_id));
grant select on school_bank to authenticated;

-- ============ 2. AUDIT LOG: every money event, written by the database, nobody can edit it ============
create table if not exists audit_log (
  id bigint generated always as identity primary key,
  school_id uuid not null references schools(id) on delete cascade,
  at timestamptz not null default now(),
  actor_id uuid, actor_name text,
  action text not null, ref_table text, ref_id uuid, amount numeric(12,2), detail text
);
create index if not exists audit_log_school on audit_log (school_id, at desc);
alter table audit_log enable row level security;
drop policy if exists audit_read on audit_log;
create policy audit_read on audit_log for select to authenticated using (is_head(school_id));
grant select on audit_log to authenticated;

create or replace function audit_lock() returns trigger language plpgsql as $$
begin
  if auth.uid() is not null and not is_platform_admin() then raise exception 'The audit log cannot be changed'; end if;
  return coalesce(new, old);
end $$;
drop trigger if exists audit_lock_t on audit_log;
create trigger audit_lock_t before update or delete on audit_log for each row execute function audit_lock();

create or replace function log_audit(p_school uuid, p_action text, p_table text, p_id uuid, p_amount numeric, p_detail text)
returns void language plpgsql security definer set search_path = public as $$
begin
  insert into audit_log (school_id, actor_id, actor_name, action, ref_table, ref_id, amount, detail)
  values (p_school, auth.uid(),
          (select full_name from school_members where school_id = p_school and user_id = auth.uid()),
          p_action, p_table, p_id, p_amount, p_detail);
end $$;
revoke execute on function log_audit(uuid, text, text, uuid, numeric, text) from public, anon, authenticated;

-- ============ 3. PAYMENTS: who accepted the money, when it was paid, when it was recorded; never deleted ============
alter table payments add column if not exists paid_at timestamptz;
update payments set paid_at = created_at where paid_at is null;
alter table payments alter column paid_at set default now();
alter table payments alter column paid_at set not null;
alter table payments add column if not exists received_by_name text;
update payments p set received_by_name = m.full_name
  from school_members m where m.school_id = p.school_id and m.user_id = p.recorded_by and p.received_by_name is null;
alter table payments add column if not exists note text;
alter table payments add column if not exists close_id uuid;      -- the cash close that banked this payment

create table if not exists cash_closes (
  id uuid primary key default gen_random_uuid(),
  school_id uuid not null references schools(id) on delete cascade,
  closed_at timestamptz not null default now(),
  closed_by uuid, closed_name text,
  payments_count int not null, expected numeric(12,2) not null, counted numeric(12,2) not null,
  difference numeric(12,2) not null, deposit_ref text, note text,
  confirmed_by uuid, confirmed_name text, confirmed_at timestamptz
);
create index if not exists cash_closes_school on cash_closes (school_id, closed_at desc);
alter table cash_closes enable row level security;
drop policy if exists cc_read on cash_closes;
create policy cc_read on cash_closes for select to authenticated using (is_admin(school_id));
grant select on cash_closes to authenticated;

-- Receipts that were cancelled stay on record here, with the reason and who cancelled them.
create table if not exists payments_void (
  id uuid primary key, school_id uuid not null references schools(id) on delete cascade,
  student_id uuid, student_name text, adm_no text, receipt_no int, amount numeric(10,2), method text, reference text,
  paid_at timestamptz, received_by_name text, recorded_by uuid, created_at timestamptz, note text,
  void_reason text not null, voided_by uuid, voided_name text, voided_at timestamptz not null default now()
);
alter table payments_void enable row level security;
drop policy if exists pv_read on payments_void;
create policy pv_read on payments_void for select to authenticated using (is_admin(school_id));
grant select on payments_void to authenticated;

drop policy if exists payments_all on payments;
drop policy if exists payments_read on payments;
drop policy if exists payments_insert on payments;
create policy payments_read on payments for select to authenticated using (is_admin(school_id));
create policy payments_insert on payments for insert to authenticated
  with check (is_admin(school_id) and recorded_by = auth.uid());

create or replace function payments_before_insert() returns trigger
language plpgsql security definer set search_path = public as $$
begin
  new.received_by_name := coalesce((select full_name from school_members
      where school_id = new.school_id and user_id = coalesce(new.recorded_by, auth.uid())), new.received_by_name);
  if new.paid_at is null then new.paid_at := now(); end if;
  if new.paid_at > now() + interval '10 minutes' then raise exception 'The time of payment cannot be in the future'; end if;
  if new.paid_at < now() - interval '90 days' then raise exception 'The time of payment is too far in the past. Check the date'; end if;
  new.close_id := null;
  return new;
end $$;
drop trigger if exists payments_bi on payments;
create trigger payments_bi before insert on payments for each row execute function payments_before_insert();
-- receipt numbers are given by the older trigger; this one runs first, which is fine.

create or replace function payments_after_insert() returns trigger
language plpgsql security definer set search_path = public as $$
begin
  perform log_audit(new.school_id, 'Payment received', 'payments', new.id, new.amount,
    'Receipt R' || lpad(coalesce(new.receipt_no, 0)::text, 5, '0') || ' · ' || new.method ||
    coalesce(' · ref ' || new.reference, '') || ' · paid ' || to_char(new.paid_at at time zone 'Africa/Harare', 'YYYY-MM-DD HH24:MI') ||
    ' · for ' || coalesce((select name from students where id = new.student_id), '?'));
  return new;
end $$;
drop trigger if exists payments_ai on payments;
create trigger payments_ai after insert on payments for each row execute function payments_after_insert();

create or replace function payments_guard() returns trigger language plpgsql as $$
begin
  if tg_op = 'DELETE' then
    if coalesce(current_setting('app.void_ok', true), '') = '1' or auth.uid() is null or is_platform_admin() then return old; end if;
    raise exception 'A payment cannot be deleted. Ask the headmaster to cancel the receipt, with a reason.';
  end if;
  if auth.uid() is not null and not is_platform_admin() and (
       new.amount is distinct from old.amount or new.student_id is distinct from old.student_id
    or new.method is distinct from old.method or new.reference is distinct from old.reference
    or new.recorded_by is distinct from old.recorded_by or new.created_at is distinct from old.created_at
    or new.paid_at is distinct from old.paid_at or new.receipt_no is distinct from old.receipt_no
    or new.received_by_name is distinct from old.received_by_name or new.school_id is distinct from old.school_id) then
    raise exception 'A recorded payment cannot be changed. Ask the headmaster to cancel the receipt, with a reason.';
  end if;
  return new;
end $$;
drop trigger if exists payments_guard_t on payments;
create trigger payments_guard_t before update or delete on payments for each row execute function payments_guard();

-- Only the headmaster cancels a receipt. The receipt is moved to the cancelled list, never lost.
create or replace function void_payment(p_payment uuid, p_reason text) returns void
language plpgsql security definer set search_path = public as $$
declare p payments%rowtype; st students%rowtype; nm text;
begin
  select * into p from payments where id = p_payment;
  if not found then raise exception 'Payment not found'; end if;
  if not is_head(p.school_id) then raise exception 'Only the headmaster can cancel a receipt'; end if;
  if length(trim(coalesce(p_reason, ''))) < 5 then raise exception 'Write the reason for cancelling this receipt'; end if;
  if p.close_id is not null then raise exception 'This cash was already banked. Record the correction as a new entry instead'; end if;
  select * into st from students where id = p.student_id;
  select full_name into nm from school_members where school_id = p.school_id and user_id = auth.uid();
  insert into payments_void (id, school_id, student_id, student_name, adm_no, receipt_no, amount, method, reference, paid_at,
      received_by_name, recorded_by, created_at, note, void_reason, voided_by, voided_name)
    values (p.id, p.school_id, p.student_id, st.name, st.adm_no, p.receipt_no, p.amount, p.method, p.reference, p.paid_at,
      p.received_by_name, p.recorded_by, p.created_at, p.note, trim(p_reason), auth.uid(), nm);
  perform set_config('app.void_ok', '1', true);
  delete from payments where id = p.id;
  perform log_audit(p.school_id, 'Receipt cancelled', 'payments', p.id, p.amount,
    'Receipt R' || lpad(coalesce(p.receipt_no, 0)::text, 5, '0') || ' · ' || trim(p_reason));
end $$;
revoke execute on function void_payment(uuid, text) from public, anon;
grant execute on function void_payment(uuid, text) to authenticated;

-- End of day: count the cash, bank it, write the deposit slip number. The headmaster then confirms.
create or replace function close_cash(p_school uuid, p_counted numeric, p_ref text, p_note text) returns uuid
language plpgsql security definer set search_path = public as $$
declare ex numeric; n int; cid uuid; nm text;
begin
  if not is_admin(p_school) then raise exception 'Only the school office can do this'; end if;
  if p_counted is null or p_counted < 0 then raise exception 'Enter the cash you counted'; end if;
  select coalesce(sum(amount), 0), count(*) into ex, n from payments where school_id = p_school and method = 'cash' and close_id is null;
  if n = 0 then raise exception 'There is no cash waiting to be banked'; end if;
  if p_counted > 0 and length(trim(coalesce(p_ref, ''))) = 0 then raise exception 'Enter the bank deposit slip number'; end if;
  select full_name into nm from school_members where school_id = p_school and user_id = auth.uid();
  insert into cash_closes (school_id, closed_by, closed_name, payments_count, expected, counted, difference, deposit_ref, note)
    values (p_school, auth.uid(), nm, n, ex, p_counted, p_counted - ex, nullif(trim(coalesce(p_ref, '')), ''), nullif(trim(coalesce(p_note, '')), ''))
    returning id into cid;
  update payments set close_id = cid where school_id = p_school and method = 'cash' and close_id is null;
  perform log_audit(p_school, case when p_counted = ex then 'Cash banked' else 'Cash banked with a difference' end, 'cash_closes', cid, p_counted,
    n || ' cash payments, expected ' || ex || ', counted ' || p_counted || coalesce(' · slip ' || nullif(trim(p_ref), ''), ''));
  return cid;
end $$;
revoke execute on function close_cash(uuid, numeric, text, text) from public, anon;
grant execute on function close_cash(uuid, numeric, text, text) to authenticated;

create or replace function confirm_cash(p_close uuid) returns void
language plpgsql security definer set search_path = public as $$
declare c cash_closes%rowtype; nm text;
begin
  select * into c from cash_closes where id = p_close;
  if not found then raise exception 'Not found'; end if;
  if not is_head(c.school_id) then raise exception 'Only the headmaster can confirm banking'; end if;
  if c.confirmed_at is not null then return; end if;
  select full_name into nm from school_members where school_id = c.school_id and user_id = auth.uid();
  update cash_closes set confirmed_by = auth.uid(), confirmed_name = nm, confirmed_at = now() where id = p_close;
  perform log_audit(c.school_id, 'Banking confirmed', 'cash_closes', c.id, c.counted, 'Slip ' || coalesce(c.deposit_ref, '-') || ' · difference ' || c.difference);
end $$;
revoke execute on function confirm_cash(uuid) from public, anon;
grant execute on function confirm_cash(uuid) to authenticated;

-- ============ 4. EXPENSES: the office requests, the headmaster approves ============
alter table expenses add column if not exists status text not null default 'approved';
alter table expenses drop constraint if exists expenses_status_check;
alter table expenses add constraint expenses_status_check check (status in ('pending', 'approved', 'rejected', 'void'));
alter table expenses add column if not exists ref_no int;
alter table expenses add column if not exists reference text;          -- invoice or receipt number from the supplier
alter table expenses add column if not exists note text;
alter table expenses add column if not exists decided_by uuid;
alter table expenses add column if not exists decided_name text;
alter table expenses add column if not exists decided_at timestamptz;
alter table expenses add column if not exists decision_note text;
alter table expenses add column if not exists self_approved boolean not null default false;

with n as (select id, row_number() over (partition by school_id order by created_at, id) rn from expenses where ref_no is null)
  update expenses e set ref_no = n.rn from n where e.id = n.id;
update expenses set decided_name = recorded_name, decided_by = recorded_by, decided_at = created_at, self_approved = true
  where decided_at is null and status = 'approved';            -- expenses from before this update

create or replace function expenses_before_insert() returns trigger
language plpgsql security definer set search_path = public as $$
declare nm text;
begin
  perform pg_advisory_xact_lock(hashtext(new.school_id::text || 'exp'));
  new.ref_no := coalesce((select max(ref_no) from expenses where school_id = new.school_id), 0) + 1;
  new.recorded_by := coalesce(new.recorded_by, auth.uid());
  select full_name into nm from school_members where school_id = new.school_id and user_id = new.recorded_by;
  new.recorded_name := coalesce(nm, new.recorded_name);
  if is_head(new.school_id) then      -- the headmaster may request money himself; it is recorded as approved by himself
    new.status := 'approved'; new.decided_by := auth.uid(); new.decided_name := nm; new.decided_at := now(); new.self_approved := true;
  else
    new.status := 'pending'; new.decided_by := null; new.decided_name := null; new.decided_at := null; new.self_approved := false;
  end if;
  return new;
end $$;
drop trigger if exists expenses_bi on expenses;
create trigger expenses_bi before insert on expenses for each row execute function expenses_before_insert();

create or replace function expenses_after_insert() returns trigger
language plpgsql security definer set search_path = public as $$
begin
  perform log_audit(new.school_id, case when new.self_approved then 'Expense by the headmaster (approved by himself)' else 'Expense requested' end,
    'expenses', new.id, new.amount, 'E' || lpad(new.ref_no::text, 5, '0') || ' · ' || new.category || ' · ' || new.description || coalesce(' · paid to ' || new.paid_to, ''));
  return new;
end $$;
drop trigger if exists expenses_ai on expenses;
create trigger expenses_ai after insert on expenses for each row execute function expenses_after_insert();

create or replace function expenses_guard() returns trigger language plpgsql as $$
begin
  if tg_op = 'DELETE' then
    if auth.uid() is null or is_platform_admin() then return old; end if;
    raise exception 'An expense cannot be deleted. The headmaster can cancel it, with a reason.';
  end if;
  if auth.uid() is not null and not is_platform_admin() and (
       new.amount is distinct from old.amount or new.category is distinct from old.category
    or new.description is distinct from old.description or new.paid_to is distinct from old.paid_to
    or new.spent_on is distinct from old.spent_on or new.recorded_by is distinct from old.recorded_by
    or new.ref_no is distinct from old.ref_no or new.school_id is distinct from old.school_id) then
    raise exception 'An expense cannot be changed after it is requested';
  end if;
  return new;
end $$;
drop trigger if exists expenses_guard_t on expenses;
create trigger expenses_guard_t before update or delete on expenses for each row execute function expenses_guard();

drop policy if exists exp_delete on expenses;

create or replace function decide_expense(p_id uuid, p_approve boolean, p_note text) returns void
language plpgsql security definer set search_path = public as $$
declare e expenses%rowtype; nm text;
begin
  select * into e from expenses where id = p_id;
  if not found then raise exception 'Expense not found'; end if;
  if not is_head(e.school_id) then raise exception 'Only the headmaster can approve expenses'; end if;
  if e.status <> 'pending' then raise exception 'This expense was already decided'; end if;
  if not p_approve and length(trim(coalesce(p_note, ''))) < 3 then raise exception 'Write the reason for declining'; end if;
  select full_name into nm from school_members where school_id = e.school_id and user_id = auth.uid();
  update expenses set status = case when p_approve then 'approved' else 'rejected' end,
    decided_by = auth.uid(), decided_name = nm, decided_at = now(), decision_note = nullif(trim(coalesce(p_note, '')), '')
   where id = p_id;
  perform log_audit(e.school_id, case when p_approve then 'Expense approved' else 'Expense declined' end, 'expenses', e.id, e.amount,
    'E' || lpad(e.ref_no::text, 5, '0') || ' · ' || e.description || coalesce(' · ' || nullif(trim(p_note), ''), ''));
end $$;
revoke execute on function decide_expense(uuid, boolean, text) from public, anon;
grant execute on function decide_expense(uuid, boolean, text) to authenticated;

create or replace function void_expense(p_id uuid, p_reason text) returns void
language plpgsql security definer set search_path = public as $$
declare e expenses%rowtype; nm text;
begin
  select * into e from expenses where id = p_id;
  if not found then raise exception 'Expense not found'; end if;
  if not is_head(e.school_id) then raise exception 'Only the headmaster can cancel an expense'; end if;
  if e.status = 'void' then return; end if;
  if length(trim(coalesce(p_reason, ''))) < 5 then raise exception 'Write the reason for cancelling this expense'; end if;
  select full_name into nm from school_members where school_id = e.school_id and user_id = auth.uid();
  update expenses set status = 'void', decided_by = auth.uid(), decided_name = nm, decided_at = now(), decision_note = trim(p_reason) where id = p_id;
  perform log_audit(e.school_id, 'Expense cancelled', 'expenses', e.id, e.amount, 'E' || lpad(e.ref_no::text, 5, '0') || ' · ' || trim(p_reason));
end $$;
revoke execute on function void_expense(uuid, text) from public, anon;
grant execute on function void_expense(uuid, text) to authenticated;

-- ============ 5. PAYMENT DETAILS: only the headmaster, and every change is logged ============
create or replace function schools_pay_guard() returns trigger language plpgsql security definer set search_path = public as $$
declare ch text := '';
begin
  if new.info is distinct from old.info and auth.uid() is not null and not is_head(new.id) and not is_platform_admin() then
    raise exception 'Only the headmaster can change the school information';
  end if;
  if new.paynow_url is distinct from old.paynow_url then ch := ch || 'Paynow link, '; end if;
  if new.pay_url is distinct from old.pay_url then ch := ch || 'payment link, '; end if;
  if new.ecocash_number is distinct from old.ecocash_number then ch := ch || 'EcoCash number (now ' || coalesce(new.ecocash_number, 'empty') || '), '; end if;
  if new.ecocash_name is distinct from old.ecocash_name then ch := ch || 'EcoCash name, '; end if;
  if ch <> '' then
    if auth.uid() is not null and not is_head(new.id) and not is_platform_admin() then
      raise exception 'Only the headmaster can change the payment details';
    end if;
    perform log_audit(new.id, 'Payment details changed', 'schools', new.id, null, rtrim(ch, ', '));
  end if;
  return new;
end $$;
drop trigger if exists schools_pay_guard_t on schools;
create trigger schools_pay_guard_t before update on schools for each row execute function schools_pay_guard();

create or replace function save_bank_details(p_school uuid, p_bank text, p_name text, p_number text, p_branch text, p_note text) returns void
language plpgsql security definer set search_path = public as $$
declare old school_bank%rowtype; num text := nullif(regexp_replace(coalesce(p_number, ''), '\s', '', 'g'), '');
begin
  if not is_head(p_school) then raise exception 'Only the headmaster can change the bank details'; end if;
  select * into old from school_bank where school_id = p_school;
  insert into school_bank (school_id, bank_name, account_name, account_number, branch, pay_note, updated_at, updated_by)
    values (p_school, nullif(trim(coalesce(p_bank, '')), ''), nullif(trim(coalesce(p_name, '')), ''), num,
            nullif(trim(coalesce(p_branch, '')), ''), nullif(trim(coalesce(p_note, '')), ''), now(), auth.uid())
  on conflict (school_id) do update set bank_name = excluded.bank_name, account_name = excluded.account_name,
    account_number = excluded.account_number, branch = excluded.branch, pay_note = excluded.pay_note,
    updated_at = now(), updated_by = auth.uid();
  perform log_audit(p_school, 'Bank details changed', 'school_bank', null, null,
    'Bank ' || coalesce(nullif(trim(p_bank), ''), '-') || ' · account ends ' || coalesce(right(num, 4), '-') ||
    ' (before: ' || coalesce(right(old.account_number, 4), 'none') || ')');
end $$;
revoke execute on function save_bank_details(uuid, text, text, text, text, text) from public, anon;
grant execute on function save_bank_details(uuid, text, text, text, text, text) to authenticated;

-- Fee changes are money decisions: log them. (Replaces the version from update 14.)
create or replace function set_grade_fee(p_school uuid, p_grade text, p_fee numeric, p_boarding_fee numeric default null)
returns void language plpgsql security definer set search_path = public as $$
declare old grade_fees%rowtype;
begin
  if not is_admin(p_school) then raise exception 'Only the school office can do this'; end if;
  if p_fee is null or p_fee < 0 then raise exception 'Enter the day fee'; end if;
  if p_boarding_fee is not null and p_boarding_fee < 0 then raise exception 'The boarding fee cannot be negative'; end if;
  select * into old from grade_fees where school_id = p_school and grade = p_grade;
  insert into grade_fees (school_id, grade, fee, boarding_fee) values (p_school, p_grade, p_fee, p_boarding_fee)
  on conflict (school_id, grade) do update set fee = excluded.fee, boarding_fee = excluded.boarding_fee;
  update students set fee = case when boarding and p_boarding_fee is not null then p_boarding_fee else p_fee end
   where school_id = p_school and grade = p_grade;
  perform log_audit(p_school, 'Fee changed', 'grade_fees', null, p_fee,
    p_grade || ' · day ' || p_fee || coalesce(' · boarding ' || p_boarding_fee, '') ||
    coalesce(' (before: day ' || old.fee || coalesce(' · boarding ' || old.boarding_fee, '') || ')', ''));
end $$;

-- ============ 6. NOTICES FOR PARENTS, FOR ALL STAFF, OR FOR TEACHERS ONLY ============
alter table notices add column if not exists audience text not null default 'parents';
alter table notices drop constraint if exists notices_audience_check;
alter table notices add constraint notices_audience_check check (audience in ('parents', 'staff', 'teachers'));
alter table notices add column if not exists author_id uuid default auth.uid();

drop policy if exists notices_read on notices;
create policy notices_read on notices for select to authenticated using (
  is_member(school_id) and (
    audience in ('parents', 'staff')
    or is_head(school_id) or author_id = auth.uid()
    or (audience = 'teachers' and exists (select 1 from school_members m
         where m.school_id = notices.school_id and m.user_id = auth.uid() and m.role = 'teacher')
        and (grade is null or teacher_grade(school_id) = grade or teaches_grade(school_id, grade)))));
drop policy if exists notices_insert on notices;
create policy notices_insert on notices for insert to authenticated
  with check ((audience = 'parents' and is_admin(school_id)) or is_head(school_id));
drop policy if exists notices_delete on notices;
create policy notices_delete on notices for delete to authenticated
  using ((audience = 'parents' and is_admin(school_id)) or is_head(school_id));

-- ============ 7. PARENT PAGE: school information, bank details, who received each payment ============
create or replace function parent_lookup(p_school uuid, p_adm text, p_last4 text)
returns json language plpgsql security definer stable set search_path = public as $$
declare s students%rowtype; paid numeric; sec boolean; hold numeric; held boolean;
begin
  select * into s from students
  where school_id = p_school and upper(adm_no) = upper(trim(p_adm))
    and right(regexp_replace(guardian_phone, '\D', '', 'g'), 4) = trim(p_last4);
  if not found then return null; end if;
  select school_type = 'secondary' into sec from schools where id = p_school;
  select coalesce(sum(amount), 0) into paid from payments where student_id = s.id;
  select results_hold_over into hold from schools where id = p_school;
  held := hold is not null and (s.fee + s.brought_forward - paid) > hold;
  return json_build_object(
    'name', s.name, 'grade', class_label(s.grade, s.stream), 'adm_no', s.adm_no,
    'fee', s.fee + s.brought_forward, 'paid', paid, 'balance', s.fee + s.brought_forward - paid,
    'info', (select info from schools where id = p_school),
    'bank', (select json_build_object('bank_name', b.bank_name, 'account_name', b.account_name,
                'account_number', b.account_number, 'branch', b.branch, 'note', b.pay_note)
             from school_bank b where b.school_id = p_school and b.account_number is not null),
    'boarding', case when s.boarding then json_build_object(
        'hostel', (select name from hostels where id = s.hostel_id),
        'room', (select label from rooms where id = s.room_id)) end,
    'rate', (select json_build_object('term', term, 'zig_per_usd', zig_per_usd)
             from exchange_rates where school_id = p_school
             order by created_at desc limit 1),
    'report_cards', coalesce((
      select json_agg(c order by c.updated_at desc) from (
        select rc.term, rc.comment, rc.teacher_name, rc.updated_at,
          case when sec then coalesce((
              select json_agg(json_build_object('subject', m.subject, 'mark', m.mark, 'comment', m.comment)
                              order by m.subject)
              from subject_marks m where m.student_id = s.id and m.term = rc.term), '[]'::json)
            else to_json(rc.marks) end as marks
        from report_cards rc
        where rc.student_id = s.id and not held
          and exists (select 1 from result_releases rr where rr.school_id = p_school and rr.term = rc.term)
        order by rc.updated_at desc limit 3) c), '[]'::json),
    'payments', coalesce((
      select json_agg(p order by p.created_at desc) from (
        select receipt_no, amount, created_at, paid_at, method, received_by_name from payments
        where student_id = s.id order by created_at desc limit 10) p), '[]'::json),
    'results_held', case when held and exists (
        select 1 from report_cards rc join result_releases rr on rr.school_id = p_school and rr.term = rc.term
        where rc.student_id = s.id) then json_build_object('over', hold) end,
    'library', case when school_has_library(p_school) then coalesce((
      select json_agg(l order by l.created_at desc) from (
        select id, title, description, subject, grade, kind, file_path, link_url, file_name, created_at
        from library_items where school_id = p_school and (grade is null or grade = s.grade)
        order by created_at desc limit 300) l), '[]'::json) end,
    'proofs', coalesce((
      select json_agg(x order by x.created_at desc) from (
        select status, amount, method, paid_on, created_at,
               case when status in ('resend', 'rejected') then staff_note end as staff_note
        from payment_proofs where student_id = s.id and status <> 'draft'
        order by created_at desc limit 8) x), '[]'::json),
    'reports', coalesce((
      select json_agg(r order by r.created_at desc) from (
        select kind, message, created_at from student_reports
        where student_id = s.id and notify_parent
        order by created_at desc limit 10) r), '[]'::json),
    'notices', coalesce((
      select json_agg(n order by n.created_at desc) from (
        select kind, title, body, event_date, created_at from notices
        where school_id = p_school and audience = 'parents' and (grade is null or grade = s.grade)
        order by created_at desc limit 10) n), '[]'::json),
    'assignments', coalesce((
      select json_agg(a order by a.created_at desc) from (
        select title, body, author_name, created_at from assignments
        where school_id = p_school and grade = s.grade and (stream is null or stream = s.stream)
          and (subject = '' or exists (select 1 from enrolments e
                                       where e.student_id = s.id and e.subject = assignments.subject))
        order by created_at desc limit 20) a), '[]'::json));
end $$;
