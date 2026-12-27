import { sb } from "@/lib/admin";
function makeCode() { return Math.floor(100000 + Math.random() * 900000).toString(); }
export async function POST(req: Request) {
  const { email } = await req.json();
  const code = makeCode();
  await sb.from("reset_codes").insert({ email, code });
  return Response.json({ ok: true });
}
