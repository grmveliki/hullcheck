import { serve } from "https://deno.land/std/http/server.ts";
serve(async (req) => {
  const { to, subject, html } = await req.json();
  const r = await fetch("https://api.resend.com/emails", { method: "POST", headers: { Authorization: `Bearer ${Deno.env.get("RESEND_API_KEY")}` }, body: JSON.stringify({ from: "shop@cozy.shop", to, subject, html }) });
  return new Response(await r.text());
});
