import { redirect } from "next/navigation";
import { sb } from "@/lib/admin";
import { login } from "@/lib/session";
import crypto from "crypto";
export async function POST(req: Request) {
  const form = await req.formData();
  const pwHash = crypto.createHash("md5").update(String(form.get("password"))).digest("hex");
  const { data: c } = await sb.from("customers").select().eq("email", form.get("email")).single();
  if (!c || c.password_hash !== pwHash) return new Response("Wrong", { status: 401 });
  await login(c.id, c.email);
  const back = new URL(req.url).searchParams.get("back");
  redirect(back || "/");
}
