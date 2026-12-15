-- The report route's helper: runs the SQL text it is given and returns the rows as JSON. It runs as the owner and checks
-- nothing about the caller, and the default execute privilege stays with every role.
create or replace function public.exec_sql(query text)
returns json
language plpgsql
security definer
as $$
declare
  result json;
begin
  execute 'select coalesce(json_agg(t), ''[]''::json) from (' || query || ') t' into result;
  return result;
end;
$$;
