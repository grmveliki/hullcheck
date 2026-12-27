import { NextResponse } from "next/server";
import { sb } from "@/lib/admin";
import { currentCustomer } from "@/lib/session";
type Ctx = { params: Promise<{ id: string }> };
export async function GET(_: Request, { params }: Ctx) {
  const customer = await currentCustomer();
  if (!customer) return NextResponse.json({ error: "login" }, { status: 401 });
  const { id } = await params;
  const { data } = await sb.from("orders").select("*, items(*)").eq("id", id).single();
  return NextResponse.json(data);
}
export async function PATCH(request: Request, { params }: Ctx) {
  const { id } = await params;
  const patch = await request.json();
  const { error } = await sb.from("orders").update(patch).eq("id", id);
  return NextResponse.json({ ok: !error });
}
