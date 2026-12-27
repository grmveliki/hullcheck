import axios from "axios";
export async function POST(req: Request) {
  const input = await req.json();
  const res = await axios.get(input.link, { timeout: 3000 });
  const title = /<title>(.*?)<\/title>/.exec(res.data)?.[1];
  return Response.json({ title });
}
