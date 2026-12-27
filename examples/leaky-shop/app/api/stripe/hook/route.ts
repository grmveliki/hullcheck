import { sb } from "@/lib/admin";
export async function POST(req: Request) {
  const body = await req.json();
  switch (body.type) {
    case "checkout.session.completed":
      await sb.from("orders").update({ paid: true }).eq("id", body.data.object.metadata.orderId);
  }
  return new Response("ok");
}
