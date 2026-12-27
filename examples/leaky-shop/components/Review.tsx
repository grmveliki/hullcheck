"use client";
import { useEffect, useRef } from "react";
export default function Review({ review }: { review: { text: string } }) {
  const el = useRef<HTMLDivElement>(null);
  useEffect(() => { if (el.current) el.current.innerHTML = review.text; }, [review]);
  return <div ref={el} />;
}
export function AdminLink() {
  const role = typeof window !== "undefined" ? localStorage.getItem("user_role") : null;
  return role === "admin" ? <a href="/admin">Admin</a> : null;
}
