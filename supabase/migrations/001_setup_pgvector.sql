-- ==============================================================================
-- 001_setup_pgvector.sql
-- Migration for Agentic RAG document embeddings with pgvector and Gemini
-- ==============================================================================

-- 1. Enable pgvector extension
create extension if not exists vector;

-- 2. Documents table with metadata
create table if not exists documents (
  id          bigserial primary key,
  source_file text not null,
  chunk_index int not null,
  content     text not null,
  embedding   vector(768),           -- Gemini gemini-embedding-001 (768 dimensions)
  sha256_hash text,
  created_at  timestamptz default now()
);

-- 3. HNSW index for high-performance cosine similarity search
create index if not exists documents_embedding_idx
  on documents using hnsw (embedding vector_cosine_ops);

-- 4. Match function for cosine similarity search
create or replace function match_documents(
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
language sql stable as $$
  select
    id,
    content,
    source_file,
    1 - (embedding <=> query_embedding) as similarity
  from documents
  where (1 - (embedding <=> query_embedding)) >= match_threshold
  order by similarity desc
  limit match_count;
$$;

-- 5. Row-Level Security (RLS) Policies
-- Allow desktop client with anon key to insert and search documents
alter table documents enable row level security;

drop policy if exists "Allow insert on documents" on documents;
create policy "Allow insert on documents"
  on documents for insert
  to anon, authenticated, service_role
  with check (true);

drop policy if exists "Allow select on documents" on documents;
create policy "Allow select on documents"
  on documents for select
  to anon, authenticated, service_role
  using (true);
