CREATE TABLE IF NOT EXISTS "public"."customers" (
  "id" uuid DEFAULT gen_random_uuid() PRIMARY KEY,
  "email" text NOT NULL,
  "password_hash" text,
  "credits" integer DEFAULT 0
);
ALTER TABLE "public"."customers" ENABLE ROW LEVEL SECURITY;
CREATE POLICY "Customers can update own data" ON "public"."customers" AS PERMISSIVE FOR UPDATE TO authenticated USING ((auth.uid() = id)) WITH CHECK ((auth.uid() = id));
CREATE POLICY "Enable read access for all users" ON "public"."customers" AS PERMISSIVE FOR SELECT TO public USING (true);
create table public.reviews (id serial primary key, text text);
alter table reviews enable row level security;
create policy "Anyone can edit" on reviews for update using ( true ) with check ( true );
create table reset_codes (email text, code text);
