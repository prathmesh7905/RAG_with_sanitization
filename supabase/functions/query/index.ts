// ==============================================================================
// supabase/functions/query/index.ts
// Supabase Edge Function for Question Embedding & pgvector Similarity Search
// ==============================================================================

import { serve } from "https://deno.land/std@0.168.0/http/server.ts";
import { createClient } from "https://esm.sh/@supabase/supabase-js@2.31.0";

const corsHeaders = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Headers": "authorization, x-client-info, apikey, content-type",
};

interface QueryPayload {
  question: string;
  match_count?: number;
  match_threshold?: number;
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
    const body: QueryPayload = await req.json();

    const question = body.question?.trim();
    const match_count = body.match_count ?? 5;
    const match_threshold = body.match_threshold ?? 0.7;

    if (!question) {
      return new Response(
        JSON.stringify({ error: "Missing required field 'question'" }),
        { status: 400, headers: { ...corsHeaders, "Content-Type": "application/json" } }
      );
    }

    // Embed question via Gemini embedContent API
    const embedUrl = `https://generativelanguage.googleapis.com/v1beta/models/gemini-embedding-001:embedContent?key=${geminiApiKey}`;

    const embedRes = await fetch(embedUrl, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        model: "models/gemini-embedding-001",
        content: { parts: [{ text: question }] },
        outputDimensionality: 768,
      }),
    });

    if (!embedRes.ok) {
      const errText = await embedRes.text();
      throw new Error(`Gemini embedding API error (status ${embedRes.status}): ${errText}`);
    }

    const embedData = await embedRes.json();
    const queryEmbedding = embedData.embedding?.values;

    if (!queryEmbedding || !Array.isArray(queryEmbedding)) {
      throw new Error("Invalid embedding vector received from Gemini API.");
    }

    // Execute match_documents RPC in pgvector
    const { data: chunks, error: rpcError } = await supabase.rpc("match_documents", {
      query_embedding: queryEmbedding,
      match_threshold: match_threshold,
      match_count: match_count,
    });

    if (rpcError) {
      throw rpcError;
    }

    return new Response(
      JSON.stringify({
        success: true,
        question,
        chunks: chunks ?? [],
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
