/**
 * AI triage across findings (ADR 0055) against a throw-away database on the development server: the summary the overview shows,
 * the suggestion on each finding of the list and the filter by it, within the repositories a person sees and their organisation.
 * Sessions are replaced by a header-driven actor. Skipped without the development PostgreSQL.
 */
import { schema } from "@garnetops/db";
import { devDatabaseUrl, type TestDatabase } from "@garnetops/db/testing";
import { eq } from "drizzle-orm";
import { Hono } from "hono";
import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";

const adminUrl = devDatabaseUrl();
const holder = vi.hoisted(() => ({ db: null as unknown }));

vi.mock("../db.ts", async () => {
  const { createTestDatabase: create, devDatabaseUrl: url } = await import("@garnetops/db/testing");
  const target = url();
  if (!target) return { db: null, pool: null, boss: null, QUEUES: {} };
  const t = await create(target, "api_ai_summary");
  holder.db = t;
  return {
    db: t.db,
    pool: t.pool,
    boss: { send: async () => "job" },
    QUEUES: { aiGenerate: "ai", aiProbe: "p" },
  };
});
vi.mock("../env.ts", async () => {
  const { generateVaultKeyPair: gen, loadVaultPublicKey: load } = await import("@garnetops/core/vault");
  return {
    env: { PUBLIC_URL: "https://garnetops.example.test/" },
    isProduction: false,
    vaultPublicKey: load(gen().publicKeyPem),
  };
});
vi.mock("../auth.ts", () => ({ auth: { api: {} } }));

// biome-ignore lint/suspicious/noExplicitAny: test helper for arbitrary response bodies
type Json = Record<string, any>;
const ORG = "org_ais_a";
const OTHER = "org_ais_b";

describe.skipIf(!adminUrl)("AI triage across findings", () => {
  let t: TestDatabase;
  let app: Hono;
  let n = 0;

  async function get(path: string, who: { org?: string; user?: string; role?: string } = {}) {
    const res = await app.request(`/api/v1${path}`, {
      headers: { "x-org": who.org ?? ORG, "x-user": who.user ?? "usr_sam", "x-role": who.role ?? "member" },
    });
    const text = await res.text();
    return {
      status: res.status,
      text,
      json: (text.startsWith("{") ? JSON.parse(text) : null) as Json | null,
    };
  }
  const rows = async (query = "", who = {}) =>
    ((await get(`/findings?pageSize=100${query}`, who)).json?.items ?? []) as Json[];

  const repo = (id: string, name: string, patch: Partial<typeof schema.repository.$inferInsert> = {}) =>
    t.db.insert(schema.repository).values({
      id,
      organizationId: ORG,
      name,
      url: `https://git.example.test/team/${name}.git`,
      authKind: "none",
      ...patch,
    });
  const finding = (
    id: string,
    repositoryId: string,
    severity: "critical" | "high" | "medium",
    patch: Partial<typeof schema.finding.$inferInsert> = {},
  ) =>
    t.db.insert(schema.finding).values({
      id,
      organizationId: ORG,
      repositoryId,
      vulnerabilityId: "CVE-2099-6000",
      dedupKey: id,
      packageName: `pkg-${id}`,
      packageVersion: "1.0.0",
      packageType: "npm",
      severity,
      severityRank: { critical: 5, high: 4, medium: 3 }[severity],
      state: "open",
      firstSeenScanId: "scan_x",
      lastSeenScanId: "scan_x",
      firstSeenAt: new Date(),
      lastSeenAt: new Date(Date.now() - ++n * 1000),
      ...patch,
    });
  /** A triage answer on a finding, as the worker leaves it. */
  async function triage(
    findingId: string,
    structured: Record<string, unknown> | null,
    status: "complete" | "failed" | "pending" = "complete",
    organizationId = ORG,
  ) {
    const threadId = `thr_${findingId}`;
    await t.db.insert(schema.chatThread).values({ id: threadId, organizationId, findingId });
    await t.db.insert(schema.chatMessage).values({
      id: `msg_${findingId}`,
      threadId,
      role: "assistant",
      kind: "triage",
      content: structured ? JSON.stringify(structured) : "",
      status,
      structured,
      error: status === "failed" ? "timeout" : null,
      model: "test-model",
    });
  }
  const said = (exploitability: string, summary = "A summary.") => ({
    exploitability,
    reachable: "unknown",
    confidence: "medium",
    summary,
    recommendation: "Update.",
    references: [],
  });

  beforeAll(async () => {
    const { handleError } = await import("../lib/problem.ts");
    const { aiRoutes } = await import("./ai.ts");
    const { findingRoutes } = await import("./findings.ts");
    t = holder.db as TestDatabase;
    await t.db.insert(schema.organization).values([
      { id: ORG, name: "A" },
      { id: OTHER, name: "B" },
    ]);
    await t.db.insert(schema.user).values([
      { id: "usr_sam", name: "Sam", email: "sam@example.com" },
      { id: "usr_alex", name: "Alex", email: "alex@example.com" },
    ]);
    await t.db
      .insert(schema.vulnerability)
      .values({ id: "CVE-2099-6000", severity: "high", knownExploited: true });
    await t.db.insert(schema.vulnerability).values({ id: "CVE-2099-6001", severity: "high" });
    await repo("repo_ais", "shop");
    await repo("repo_ais_private", "alex-tool", { visibility: "private", ownerUserId: "usr_alex" });
    await repo("repo_ais_aside", "old", { inactiveAt: new Date() });

    await finding("fnd_likely", "repo_ais", "high");
    await triage("fnd_likely", said("likely", `Reachable from the login form. ${"x".repeat(400)}`));
    await finding("fnd_unlikely", "repo_ais", "critical");
    await triage("fnd_unlikely", said("unlikely"));
    // An answer that is not the three words reads as unknown; one on a medium finding counts in the verdicts only.
    await finding("fnd_odd", "repo_ais", "medium");
    await triage("fnd_odd", said("certainly"));
    // Asked, and the answer failed or is still being written: no suggestion, and not asked about again by itself.
    await finding("fnd_failed", "repo_ais", "high");
    await triage("fnd_failed", null, "failed");
    await finding("fnd_pending", "repo_ais", "high");
    await triage("fnd_pending", null, "pending");
    // Nobody asked: critical before high, and among equals the known exploited one first.
    await finding("fnd_new_high", "repo_ais", "high", { vulnerabilityId: "CVE-2099-6001" });
    await finding("fnd_new_kev", "repo_ais", "high");
    await finding("fnd_new_critical", "repo_ais", "critical", { vulnerabilityId: "CVE-2099-6001" });
    await finding("fnd_new_medium", "repo_ais", "medium");
    // Not open, set aside, or private to somebody else: none of them counts for Sam.
    await finding("fnd_resolved", "repo_ais", "critical", { state: "resolved" });
    await triage("fnd_resolved", said("likely"));
    await finding("fnd_aside", "repo_ais_aside", "critical");
    await finding("fnd_private", "repo_ais_private", "critical");
    await triage("fnd_private", said("likely", "About Alex's tool."));

    const v1 = new Hono().use("*", async (c, next) => {
      c.set(
        "actor" as never,
        {
          userId: c.req.header("x-user"),
          organizationId: c.req.header("x-org"),
          role: c.req.header("x-role"),
          ip: null,
          strongAuthAt: new Date(),
        } as never,
      );
      await next();
    });
    v1.route("/ai", aiRoutes as never);
    v1.route("/findings", findingRoutes as never);
    app = new Hono().onError(handleError).route("/api/v1", v1) as unknown as Hono;
  }, 60_000);

  afterAll(async () => {
    await t?.drop();
  });

  it("says that no model is connected, and still shows what earlier suggestions said", async () => {
    const summary = (await get("/ai/summary")).json;
    expect(summary).toMatchObject({ state: "not-configured", canAsk: false });
    expect(summary?.verdicts).toEqual({ likely: 1, unlikely: 1, unknown: 1 });
  });

  it("sums up the open findings a person sees: how many have a suggestion, what they say, whom to ask about next", async () => {
    await t.db.insert(schema.aiSettings).values({
      organizationId: ORG,
      baseUrl: "https://inference.hetzner.com/v1",
      model: "zai-org/GLM-5.3-Flash",
      enabled: true,
      endpointScope: "external",
      externalAckHost: "inference.hetzner.com",
    });
    const summary = (await get("/ai/summary")).json as Json;
    expect(summary).toMatchObject({
      state: "ready",
      model: "zai-org/GLM-5.3-Flash",
      provider: "hetzner",
      scope: "external",
      canAsk: true,
      // Critical and high, open: seven; two have a finished suggestion; three were never asked about.
      serious: { open: 7, triaged: 2, notAsked: 3 },
      verdicts: { likely: 1, unlikely: 1, unknown: 1 },
      next: ["fnd_new_critical", "fnd_new_kev", "fnd_new_high"],
    });
    // What the model thinks can be exploited first, then the worst.
    expect(summary.latest.map((x: Json) => x.findingId)).toEqual(["fnd_likely", "fnd_unlikely", "fnd_odd"]);
    expect(summary.latest[0]).toMatchObject({
      vulnerabilityId: "CVE-2099-6000",
      severity: "high",
      packageName: "pkg-fnd_likely",
      repositoryName: "shop",
      exploitability: "likely",
      reachable: "unknown",
      confidence: "medium",
    });
    // The summary is the model's text, cut; the list never carries the whole answer, a key or the address.
    expect(summary.latest[0].summary).toHaveLength(240);
    expect(summary.latest[2].exploitability).toBe("unknown");
    expect(JSON.stringify(summary)).not.toContain("inference.hetzner.com");

    // A viewer reads it and cannot ask.
    expect((await get("/ai/summary", { role: "viewer" })).json).toMatchObject({
      state: "ready",
      canAsk: false,
    });
    // Alex sees their private repository too.
    const alex = (await get("/ai/summary", { user: "usr_alex" })).json as Json;
    expect(alex.serious).toEqual({ open: 8, triaged: 3, notAsked: 3 });
    expect(alex.latest.map((x: Json) => x.findingId)).toContain("fnd_private");
    expect(JSON.stringify(summary)).not.toContain("Alex's tool");
    // Another organisation has nothing of this, and no model.
    expect((await get("/ai/summary", { org: OTHER })).json).toMatchObject({
      state: "not-configured",
      serious: { open: 0, triaged: 0, notAsked: 0 },
      verdicts: { likely: 0, unlikely: 0, unknown: 0 },
      next: [],
      latest: [],
    });
    // Switched off: what was suggested stays readable, nobody can ask.
    await t.db
      .update(schema.aiSettings)
      .set({ enabled: false })
      .where(eq(schema.aiSettings.organizationId, ORG));
    expect((await get("/ai/summary")).json).toMatchObject({ state: "disabled", canAsk: false });
    await t.db
      .update(schema.aiSettings)
      .set({ enabled: true })
      .where(eq(schema.aiSettings.organizationId, ORG));
  });

  it("shows the suggestion on each finding of the list and filters by it", async () => {
    const marks = Object.fromEntries((await rows()).map((row) => [row.id, row.ai?.exploitability ?? null]));
    expect(marks).toMatchObject({
      fnd_likely: "likely",
      fnd_unlikely: "unlikely",
      fnd_odd: "unknown",
      fnd_failed: null,
      fnd_pending: null,
      fnd_new_kev: null,
    });
    expect((await rows()).find((row) => row.id === "fnd_likely")?.ai).toEqual({
      exploitability: "likely",
      reachable: "unknown",
      confidence: "medium",
    });
    const ids = async (query: string, who = {}) => (await rows(query, who)).map((row) => row.id).sort();
    expect(await ids("&triage=likely")).toEqual(["fnd_likely"]);
    expect(await ids("&triage=unlikely")).toEqual(["fnd_unlikely"]);
    expect(await ids("&triage=unknown")).toEqual(["fnd_odd"]);
    expect(await ids("&triage=none")).toEqual([
      "fnd_failed",
      "fnd_new_critical",
      "fnd_new_high",
      "fnd_new_kev",
      "fnd_new_medium",
      "fnd_pending",
    ]);
    expect(await ids("&triage=likely", { user: "usr_alex" })).toEqual(["fnd_likely", "fnd_private"]);
    expect(await ids("&triage=likely&state=all")).toEqual(["fnd_likely", "fnd_resolved"]);
    expect((await get("/findings?triage=maybe")).status).toBe(422);
    expect((await get("/findings/counts?triage=likely")).json?.states).toEqual({
      open: 1,
      accepted: 0,
      resolved: 1,
    });
    const file = await get("/findings/export?format=txt&triage=likely");
    expect(file.text).toContain("AI suggestion: likely exploitable");
    expect(file.text).toContain("pkg-fnd_likely");
    expect(file.text).not.toContain("pkg-fnd_unlikely");
    // A suggestion is not a state: every finding is what it was.
    const states = await t.db
      .select({ id: schema.finding.id, state: schema.finding.state })
      .from(schema.finding);
    expect(states.filter((x) => x.state !== "open").map((x) => x.id)).toEqual(["fnd_resolved"]);
  });
});
