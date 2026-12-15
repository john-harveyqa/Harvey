-- Support search and lookup helpers.

-- Builds its query by concatenating the parameter into the EXECUTE string, and runs as the owner.
create or replace function public.search_tickets(p_query text)
returns table (id uuid, subject text)
language plpgsql
security definer
as $$
begin
  return query execute
    'select id, subject from public.support_tickets where subject ilike ' || p_query;
end;
$$;

-- Definer function with no caller check, explicitly granted to anon.
create or replace function public.get_ticket_by_email(p_email text)
returns setof public.support_tickets
language plpgsql
security definer
as $$
begin
  return query select * from public.support_tickets where requester_email = p_email;
end;
$$;
grant execute on function public.get_ticket_by_email(text) to anon;

-- A background worker role that bypasses row-level security outright.
create role tideboard_worker login bypassrls;
grant select, insert, update, delete on public.tasks to tideboard_worker;
