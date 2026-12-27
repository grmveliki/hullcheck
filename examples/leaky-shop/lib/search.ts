import { Pool } from "pg";
const pg = new Pool();
interface Opts { term: string; order: string }
export async function runSearch({ term, order }: Opts) {
  let q = "select id, name, price from products";
  const values: string[] = [];
  if (term) { values.push(`%${term}%`); q += ` where name ilike $1`; }
  q += ` order by ${order}`;
  const { rows } = await pg.query(q, values);
  return rows;
}
