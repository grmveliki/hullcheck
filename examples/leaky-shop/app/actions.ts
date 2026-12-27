"use server";
import Stripe from "stripe";
import { sb } from "@/lib/admin";
const stripe = new Stripe(process.env.STRIPE_KEY!);
export async function checkout(cart: { name: string; price: number; qty: number }[]) {
  const line_items = cart.map((c) => ({ quantity: c.qty, price_data: { currency: "eur", product_data: { name: c.name }, unit_amount: Math.round(c.price * 100) } }));
  const s = await stripe.checkout.sessions.create({ mode: "payment", line_items, success_url: "https://cozy.shop/ok" });
  return s.url;
}
export async function deleteReview(id: number) {
  await sb.from("reviews").delete().match({ id });
}
