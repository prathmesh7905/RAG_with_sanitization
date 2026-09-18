// ==============================================================================
// supabase/functions/ingest/index.ts
// Supabase Edge Function for Document Chunk Ingestion & Vector Embedding
// ==============================================================================

import { serve } from "https://deno.land/std@0.168.0/http/server.ts";
import { createClient } from "https://esm.sh/@supabase/supabase-js@2.31.0";

const corsHeaders = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Headers": "authorization, x-client-info, apikey, content-type",
};

interface IngestPayload {
  chunks: string[];
  source_file: string;
  sha256: string;
}

serve(async (req: Request) => {
  // Handle CORS preflight
  if (req.method === "OPTIONS") {
    return new Response("ok", { headers: corsHeaders });
  }

  try {
    const supabaseUrl = Deno.env.get("SUPABASE_URL") ?? "";
    const supabaseKey = Deno.env.get("SUPABASE_SERVICE_ROLE_KEY") ?? Deno.env.get("SUPABASE_ANON_KEY") ?? "";
    const geminiApiKey = Deno.env.get("GEMINI_API_KEY") ?? "";

    if (!supabaseUrl || !supabaseKey) {
      throw new Error("Supabase credentials missing in Edge Function environment.");
    }
    if (!geminiApiKey) {
      throw new Error("GEMINI_API_KEY missing in Edge Function environment.");
    }

    const supabase = createClient(supabaseUrl, supabaseKey);
    const body: IngestPayload = await req.json();

    const { chunks, source_file, sha256 } = body;

    if (!Array.isArray(chunks) || chunks.length === 0) {
      return new Response(
        JSON.stringify({ error: "Missing or empty 'chunks' array" }),
        { status: 400, headers: { ...corsHeaders, "Content-Type": "application/json" } }
      );
    }

    // Embed all chunks via Gemini batchEmbedContents API
    // gemini-embedding-001 with outputDimensionality=768 produces 768-dimensional float vectors
    const embedUrl = `https://generativelanguage.googleapis.com/v1beta/models/gemini-embedding-001:batchEmbedContents?key=${geminiApiKey}`;

    const requests = chunks.map((chunk) => ({
      model: "models/gemini-embedding-001",
      content: { parts: [{ text: chunk }] },
      outputDimensionality: 768,
    }));

    const embedRes = await fetch(embedUrl, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ requests }),
    });

    if (!embedRes.ok) {
      const errText = await embedRes.text();
      throw new Error(`Gemini embedding API error (status ${embedRes.status}): ${errText}`);
    }

    const embedData = await embedRes.json();
    const embeddings = embedData.embeddings ?? [];

    if (embeddings.length !== chunks.length) {
      throw new Error(`Mismatched embedding count: expected ${chunks.length}, got ${embeddings.length}`);
    }

    // Prepare rows for insertion
    const rows = chunks.map((chunk, idx) => ({
      source_file: source_file || "unknown",
      chunk_index: idx,
      content: chunk,
      embedding: embeddings[idx].values,
      sha256_hash: sha256 || null,
    }));

    // Batch insert into documents table
    const { error: insertError } = await supabase.from("documents").insert(rows);

    if (insertError) {
      throw insertError;
    }

    return new Response(
      JSON.stringify({
        success: true,
        inserted: rows.length,
        source_file,
      }),
      { status: 200, headers: { ...corsHeaders, "Content-Type": "application/json" } }
    );
  } catch (err: any) {
    return new Response(
      JSON.stringify({ success: false, error: err.message || String(err) }),
      { status: 500, headers: { ...corsHeaders, "Content-Type": "application/json" } }
    );
  }
});
