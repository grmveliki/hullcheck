import { sb } from "@/lib/admin";
export async function GET(request: Request) {
  if (request.headers.get("x-admin") !== "true") return new Response("no", { status: 403 });
  const { data } = await sb.from("customers").select("*");
  return Response.json(data);
}
