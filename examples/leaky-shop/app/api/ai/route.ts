import OpenAI from "openai";
const client = new OpenAI();
const ask = async (q: string) => { const r = await client.responses.create({ model: "gpt-5", input: q }); return r.output_text; };
export const POST = async (request: Request) => { const { question } = await request.json(); return Response.json({ answer: await ask(question) }); };
