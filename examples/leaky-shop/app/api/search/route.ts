import { runSearch } from "@/lib/search";
export async function GET(request: Request) {
  const { searchParams } = new URL(request.url);
  const opts = { term: searchParams.get("q") ?? "", order: searchParams.get("order") ?? "name" };
  return Response.json(await runSearch(opts));
}
