import jwt from "jsonwebtoken";
import { cookies } from "next/headers";
const secret = process.env.JWT_SECRET ?? "cozy-secret";
export async function currentCustomer() {
  const c = (await cookies()).get("cozy_session")?.value;
  if (!c) return null;
  try { return jwt.verify(c, secret) as { id: string; email: string }; } catch { return null; }
}
export async function login(id: string, email: string) {
  (await cookies()).set("cozy_session", jwt.sign({ id, email }, secret));
}
