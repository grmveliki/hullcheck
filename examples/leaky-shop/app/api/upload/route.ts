import { writeFile } from "fs/promises";
import path from "path";
export async function POST(request: Request) {
  const form = await request.formData();
  const file = form.get("file") as File;
  const buf = Buffer.from(await file.arrayBuffer());
  const target = path.join(process.cwd(), "public/uploads", file.name);
  await writeFile(target, buf);
  return Response.json({ url: "/uploads/" + file.name });
}
