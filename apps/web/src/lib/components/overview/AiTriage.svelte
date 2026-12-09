<script lang="ts">
  import { AI_PROVIDERS } from "@garnetops/core/ai-providers";
  import { Sparkles, TriangleAlert } from "@lucide/svelte";
  import { createQuery, useQueryClient } from "@tanstack/svelte-query";
  import { onDestroy } from "svelte";
  import { ApiError, api } from "../../api.ts";
  import { language, type MessageKey, t } from "../../i18n.svelte.ts";
  import type { AiSummary, AiThread } from "../../types.ts";
  import { href } from "../../url.ts";
  import { camel } from "../ai/ai-panel.ts";
  import Card from "../Card.svelte";
  import CardHeader from "../CardHeader.svelte";
  import QueryStatus from "../QueryStatus.svelte";
  import RepositoryLink from "../RepositoryLink.svelte";
  import Badge from "../ui/Badge.svelte";
  import Button from "../ui/Button.svelte";
  import ButtonLink from "../ui/ButtonLink.svelte";
  import SeverityBadge from "../ui/SeverityBadge.svelte";

  /**
   * AI triage on the overview (ADR 0055): whether a model can be asked, how much of what matters has a suggestion, what the
   * suggestions say, and one button that asks about the next findings. Everything here is a suggestion in neutral words: it
   * changes no finding, and it is never shown as a result.
   *
   * "Triage the next" asks about one finding at a time from this page, through the same request a person makes on a finding,
   * so every limit of that request holds. It stops when the page is left.
   */
  let { admin }: { admin: boolean } = $props();
  const queryClient = useQueryClient();

  /** Findings one click asks about. */
  const BATCH = 10;
  let run = $state<{ total: number; done: number; failed: number; active: boolean } | null>(null);
  let note = $state<string | null>(null);
  /** Set by "Stop after this one" and when the page is left: the finding being asked about is the last. */
  let stopping = $state(false);
  onDestroy(() => {
    stopping = true;
  });

  const summary = createQuery(() => ({
    queryKey: ["ai-summary"],
    queryFn: () => api<AiSummary>("/ai/summary"),
    refetchInterval: 30_000,
  }));
  const data = $derived(summary.data);
  const suggestions = $derived(
    data ? data.verdicts.likely + data.verdicts.unlikely + data.verdicts.unknown : 0,
  );
  const nextCount = $derived(Math.min(BATCH, data?.next.length ?? 0));

  const wait = (ms: number) => new Promise((resolve) => setTimeout(resolve, ms));
  const reason = (code: string | null | undefined) =>
    t(`ai.error.${camel(code ?? "internal")}` as MessageKey);

  type Outcome = { kind: "answered" } | { kind: "failed"; error: string } | { kind: "blocked"; text: string };

  /** Asks about one finding and waits for the answer. A busy model is waited for; anything else ends the run. */
  async function triageOne(id: string): Promise<Outcome> {
    for (let attempt = 0; ; attempt++) {
      try {
        await api(`/ai/findings/${id}/triage`, { method: "POST", body: { language: language() } });
        break;
      } catch (e) {
        if (e instanceof ApiError && e.status === 429 && attempt < 12 && !stopping) {
          await wait(5000);
          continue;
        }
        return {
          kind: "blocked",
          text:
            e instanceof ApiError && e.status === 429
              ? t("ai.askError.busy")
              : e instanceof ApiError && e.code === "ai-not-ready"
                ? t("ai.askError.notReady")
                : t("ai.askError.generic"),
        };
      }
    }
    // The longest answer is ten minutes; the worker ends anything older.
    for (let i = 0; i < 420; i++) {
      await wait(1500);
      const thread = await api<AiThread>(`/ai/findings/${id}/thread`).catch(() => null);
      const answer = thread?.messages.find((m) => m.kind === "triage");
      if (answer?.status === "complete") return { kind: "answered" };
      if (answer?.status === "failed" || answer?.status === "stopped")
        return { kind: "failed", error: answer.error ?? "internal" };
      if (stopping && i > 0) return { kind: "answered" };
    }
    return { kind: "failed", error: "timeout" };
  }

  async function triageNext() {
    const ids = (data?.next ?? []).slice(0, BATCH);
    if (ids.length === 0 || run?.active) return;
    stopping = false;
    note = null;
    run = { total: ids.length, done: 0, failed: 0, active: true };
    let failedInARow = 0;
    for (const id of ids) {
      if (stopping) break;
      const outcome = await triageOne(id);
      if (outcome.kind === "blocked") {
        note = t("overview.ai.stopped", { reason: outcome.text });
        break;
      }
      run = { ...run, done: run.done + 1, failed: run.failed + (outcome.kind === "failed" ? 1 : 0) };
      void queryClient.invalidateQueries({ queryKey: ["ai-summary"] });
      if (outcome.kind === "failed") {
        // A model that keeps failing costs time and, with a hosted one, money: three in a row is enough.
        if (++failedInARow >= 3) {
          note = t("overview.ai.stoppedFailing", { reason: reason(outcome.error) });
          break;
        }
      } else failedInARow = 0;
    }
    run = { ...run, active: false };
    await queryClient.invalidateQueries({ queryKey: ["ai-summary"] });
    void queryClient.invalidateQueries({ queryKey: ["findings"] });
  }
</script>

{#snippet figure(label: string, value: string | number, link?: string)}
  <div class="bg-card px-5 py-3">
    <dt class="text-[13px] text-muted-foreground">{label}</dt>
    <dd class="mt-0.5 text-lg font-semibold">
      {#if link}<a class="underline-offset-4 hover:underline" href={link}>{value}</a>{:else}{value}{/if}
    </dd>
  </div>
{/snippet}

<Card class="@container/ai" id="ai-triage">
  <CardHeader title={t("overview.ai.title")} description={t("overview.ai.description")}>
    {#snippet actions()}
      {#if data?.state === "ready" && data.scope === "external"}
        <Badge tone="medium"><TriangleAlert aria-hidden="true" />{t("ai.externalBadge")}</Badge>
      {/if}
    {/snippet}
  </CardHeader>
  <div data-testid="overview-ai" data-state={data?.state}>
    {#if !data}
      <QueryStatus query={summary} />
    {:else}
      {#if data.state !== "ready"}
        <div class="grid justify-items-start gap-3 px-5 pb-4">
          <p class="text-muted-foreground">
            {data.state === "disabled"
              ? admin
                ? t("overview.ai.disabledAdmin")
                : t("overview.ai.disabled")
              : admin
                ? t("overview.ai.notConfiguredAdmin")
                : t("overview.ai.notConfigured")}
          </p>
          {#if admin}
            <ButtonLink href="/settings?section=ai">
              <Sparkles aria-hidden="true" class="size-4" />{t("overview.ai.setUp")}
            </ButtonLink>
          {/if}
        </div>
      {/if}
      {#if data.state === "ready" || suggestions > 0}
        <dl class="grid grid-cols-2 gap-px border-y bg-border @2xl/ai:grid-cols-4" data-testid="overview-ai-figures">
          {@render figure(
            t("overview.ai.coverage"),
            t("overview.ai.coverageValue", { triaged: data.serious.triaged, open: data.serious.open }),
          )}
          {@render figure(t("overview.ai.likely"), data.verdicts.likely, href("/findings", { triage: "likely" }))}
          {@render figure(t("overview.ai.unlikely"), data.verdicts.unlikely, href("/findings", { triage: "unlikely" }))}
          {@render figure(t("overview.ai.unknown"), data.verdicts.unknown, href("/findings", { triage: "unknown" }))}
        </dl>
        {#if data.latest.length === 0}
          <p class="px-5 py-4 text-muted-foreground">{t("overview.ai.empty")}</p>
        {:else}
          <table class="w-full text-left" data-testid="overview-ai-latest">
            <thead class="text-sm text-muted-foreground">
              <tr class="border-b">
                <th class="px-5 py-2.5 font-medium">{t("overview.ai.columnFinding")}</th>
                <th class="px-3 py-2.5 font-medium">{t("overview.ai.columnSuggestion")}</th>
                <th class="hidden px-5 py-2.5 font-medium @3xl/ai:table-cell">{t("overview.ai.columnSummary")}</th>
              </tr>
            </thead>
            <tbody>
              {#each data.latest as row (row.findingId)}
                <tr class="border-b align-top last:border-0">
                  <td class="px-5 py-2.5">
                    <div class="flex flex-wrap items-center gap-x-2 gap-y-1">
                      <SeverityBadge severity={row.severity} />
                      <a
                        class="font-medium break-all underline-offset-4 hover:underline"
                        href={href("/findings", { id: row.findingId, ai: "1" })}
                        aria-label={t("overview.ai.open", { id: row.vulnerabilityId })}>{row.vulnerabilityId}</a
                      >
                    </div>
                    <div class="font-mono text-sm break-all text-muted-foreground">
                      {row.packageName}
                      {row.packageVersion}
                    </div>
                    <div class="text-sm"><RepositoryLink id={row.repositoryId} name={row.repositoryName} /></div>
                  </td>
                  <td class="px-3 py-2.5 text-sm">
                    <span class="block font-medium"
                      >{t("overview.ai.exploitable", { value: t(`ai.value.${row.exploitability}`) })}</span
                    >
                    <span class="block text-muted-foreground"
                      >{t("overview.ai.reachable", { value: t(`ai.value.${row.reachable}`) })}</span
                    >
                    <!-- Below the width of the summary column, the model's words move here. -->
                    <span class="mt-1 block text-muted-foreground @3xl/ai:hidden">{row.summary}</span>
                  </td>
                  <td class="hidden px-5 py-2.5 text-sm text-muted-foreground @3xl/ai:table-cell">{row.summary}</td>
                </tr>
              {/each}
            </tbody>
          </table>
        {/if}
      {/if}
      {#if data.state === "ready"}
        <div class="flex flex-wrap items-center gap-x-4 gap-y-2 border-t px-5 py-3 text-sm" data-testid="overview-ai-actions">
          {#if run?.active}
            <span role="status">
              {t("overview.ai.running", { current: Math.min(run.done + 1, run.total), total: run.total })}
              <span class="text-muted-foreground">{t("overview.ai.runningHint")}</span>
            </span>
            <Button disabled={stopping} onclick={() => (stopping = true)}>{t("overview.ai.stop")}</Button>
          {:else}
            {#if data.canAsk && nextCount > 0}
              <Button onclick={triageNext}>
                <Sparkles aria-hidden="true" class="size-4" />{t("overview.ai.triageNext", { count: nextCount })}
              </Button>
            {/if}
            {#if data.serious.notAsked > 0}
              <span class="text-muted-foreground">{t("overview.ai.notAsked", { count: data.serious.notAsked })}</span>
            {/if}
            {#if run}
              <span role="status">
                {t("overview.ai.finished", { done: run.done })}
                {#if run.failed > 0}{t("overview.ai.finishedFailed", { failed: run.failed })}{/if}
              </span>
            {/if}
          {/if}
          {#if note}<span role="alert" class="text-critical">{note}</span>{/if}
          <span class="ml-auto text-muted-foreground" data-testid="overview-ai-model">
            {data.provider
              ? t("overview.ai.hostedLine", { provider: AI_PROVIDERS[data.provider].name, model: data.model ?? "" })
              : t("overview.ai.modelLine", { model: data.model ?? "" })}
          </span>
        </div>
      {/if}
    {/if}
  </div>
</Card>
