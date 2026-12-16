-- A signed-in user may upload into their own folder: the first path segment is their user id. The policy names no
-- bucket, so it applies to every bucket and leaves the per-bucket read policy above (exports_read_anon) as it was.

create policy storage_owner_upload on storage.objects
  for insert
  to authenticated
  with check ((storage.foldername(name))[1] = (select auth.uid())::text);
