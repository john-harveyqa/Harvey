-- Storage buckets.

insert into storage.buckets (id, name, public, file_size_limit)
values ('attachments', 'attachments', true, 52428800);

insert into storage.buckets (id, name, public)
values ('exports', 'exports', false);

-- A private bucket whose read policy nonetheless opens every object to anon.
create policy exports_read_anon on storage.objects
  for select
  to anon
  using (bucket_id = 'exports');
