/**
 * What the model suggested about findings, for lists (ADR 0055): the finished, structured triage of a finding, read where
 * findings are listed. A suggestion is shown next to a finding and can be filtered by; it never changes one.
 */
import { CONFIDENCE, EXPLOITABILITY, REACHABLE, type TriageFilter } from "@garnetops/core/ai";
import { schema } from "@garnetops/db";
import { and, eq, inArray, isNotNull, type SQL, sql } from "drizzle-orm";
import { db } from "../db.ts";

const f = schema.finding;
const thread = schema.chatThread;
const msg = schema.chatMessage;

/** The suggestion as lists show it. The summary and the recommendation stay in the conversation. */
export interface Verdict {
  exploitability: (typeof EXPLOITABILITY)[number];
  reachable: (typeof REACHABLE)[number];
  confidence: (typeof CONFIDENCE)[number];
}

const oneOf = <T extends string>(values: readonly T[], value: unknown, fallback: T): T =>
  values.find((v) => v === value) ?? fallback;

/** Reads the stored shape again: what is in the database was validated when it was written, and is still not trusted. */
export function verdictOf(structured: unknown): Verdict | null {
  if (!structured || typeof structured !== "object") return null;
  const s = structured as Record<string, unknown>;
  return {
    exploitability: oneOf(EXPLOITABILITY, s.exploitability, "unknown"),
    reachable: oneOf(REACHABLE, s.reachable, "unknown"),
    confidence: oneOf(CONFIDENCE, s.confidence, "low"),
  };
}

/** The exploitability of a finding's finished triage, or null when there is none. One triage per finding's conversation. */
export const exploitabilityOf = (findingId: SQL | typeof f.id): SQL<string | null> =>
  sql<string | null>`(select ${msg.structured}->>'exploitability' from ${thread}
    join ${msg} on ${msg.threadId} = ${thread.id}
    where ${thread.findingId} = ${findingId} and ${msg.kind} = 'triage' and ${msg.status} = 'complete'
      and ${msg.structured} is not null
    limit 1)`;

/** True when the finding has a triage answer in any state: asked, being written, finished or failed. */
export const hasTriage = (findingId: SQL | typeof f.id): SQL<boolean> =>
  sql<boolean>`exists (select 1 from ${thread} join ${msg} on ${msg.threadId} = ${thread.id}
    where ${thread.findingId} = ${findingId} and ${msg.kind} = 'triage')`;

/** The findings whose suggestion says this, or that have no finished suggestion (`none`). */
export function triageCondition(want: TriageFilter): SQL {
  const verdict = exploitabilityOf(f.id);
  if (want === "none") return sql`${verdict} is null`;
  // A stored value outside the three reads as "unknown", as `verdictOf` reads it.
  if (want === "unknown") return sql`(${verdict} is not null and ${verdict} not in ('likely', 'unlikely'))`;
  return sql`${verdict} = ${want}`;
}

/** The suggestions for a page of findings, in one query. */
export async function verdictsOf(findingIds: string[]): Promise<Map<string, Verdict>> {
  const map = new Map<string, Verdict>();
  if (findingIds.length === 0) return map;
  const rows = await db
    .select({ findingId: thread.findingId, structured: msg.structured })
    .from(thread)
    .innerJoin(msg, eq(msg.threadId, thread.id))
    .where(
      and(
        inArray(thread.findingId, findingIds),
        eq(msg.kind, "triage"),
        eq(msg.status, "complete"),
        isNotNull(msg.structured),
      ),
    );
  for (const row of rows) {
    const verdict = verdictOf(row.structured);
    if (verdict) map.set(row.findingId, verdict);
  }
  return map;
}
