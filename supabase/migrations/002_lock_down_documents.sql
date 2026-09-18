-- Lock document storage behind the trusted Edge Functions.
-- Apply after 001_setup_pgvector.sql.

-- Remove direct PostgREST table access from public client roles.
revoke all on table public.documents from anon, authenticated;
drop policy if exists "Allow insert on documents" on public.documents;
drop policy if exists "Allow select on documents" on public.documents;

-- The Edge Functions use the service-role connection for these operations.
grant all on table public.documents to service_role;
grant usage, select on sequence public.documents_id_seq to service_role;

-- Prevent direct RPC calls from public client roles.
revoke execute on function public.match_documents(vector, double precision, integer)
  from public, anon, authenticated;
grant execute on function public.match_documents(vector, double precision, integer)
  to service_role;

-- Keep search work bounded even if a trusted caller sends bad parameters.
create or replace function public.match_documents(
  query_embedding vector(768),
  match_threshold float default 0.7,
  match_count     int   default 5
)
returns table(
  id          bigint,
  content     text,
  source_file text,
  similarity  float
)
language sql
stable
set search_path = public
as $$
  select
    id,
    content,
    source_file,
    1 - (embedding <=> query_embedding) as similarity
  from public.documents
  where (1 - (embedding <=> query_embedding)) >= greatest(0.0, least(match_threshold, 1.0))
  order by similarity desc
  limit least(greatest(match_count, 1), 50);
$$;

revoke execute on function public.match_documents(vector, double precision, integer)
  from public, anon, authenticated;
grant execute on function public.match_documents(vector, double precision, integer)
  to service_role;
