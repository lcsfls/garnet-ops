<script lang="ts">
  import {
    GitPullRequest,
    KeyRound,
    ListChecks,
    Plus,
    RefreshCw,
    Trash2,
    TriangleAlert,
  } from "@lucide/svelte";
  import { createMutation, createQuery, useQueryClient } from "@tanstack/svelte-query";
  import { ApiError, api } from "../../../api.ts";
  import { forgeHost, unconnectedApps } from "../../../forge-sign-in.ts";
  import { formatRelative } from "../../../format.ts";
  import { t } from "../../../i18n.svelte.ts";
  import { isAdmin } from "../../../nav.ts";
  import type { Me } from "../../../session.ts";
  import { StepUp } from "../../../step-up.svelte.ts";
  import { toast } from "../../../toast.svelte.ts";
  import type { AvailableForgeApp, ForgeConnection } from "../../../types.ts";
  import Card from "../../Card.svelte";
  import CardHeader from "../../CardHeader.svelte";
  import QueryStatus from "../../QueryStatus.svelte";
  import StepUpPrompt from "../../StepUpPrompt.svelte";
  import Badge from "../../ui/Badge.svelte";
  import Button from "../../ui/Button.svelte";
  import Checkbox from "../../ui/Checkbox.svelte";
  import ConfirmDialog from "../../ui/ConfirmDialog.svelte";
  import AddConnectionDialog from "./AddConnectionDialog.svelte";
  import PullRequestsDialog from "./PullRequestsDialog.svelte";
  import RepositoryPicker from "./RepositoryPicker.svelte";
  import SignInAppsCard from "./SignInAppsCard.svelte";
  import SignInDialog from "./SignInDialog.svelte";

  const KNOWN_PROBLEMS = [
    "token-rejected",
    "sign-in-expired",
    "forbidden",
    "rate-limited",
    "timeout",
    "tls",
    "unresolvable",
    "address-refused",
    "connection-failed",
  ] as const;

  /**
   * Settings → Connected accounts (ADR 0030): the signed-in person's own accounts on GitHub, Gitea or Forgejo. Each
   * lists the repositories it can see; picking them adds them private to the person. Nobody else sees this list.
   */
  let { me }: { me: Me } = $props();

  const queryClient = useQueryClient();
  const stepUp = new StepUp();
  const canEdit = $derived(me.role !== "viewer");
  const connections = createQuery(() => ({
    queryKey: ["forge-connections"],
    queryFn: () => api<ForgeConnection[]>("/forge-connections"),
    // A new token is checked by the worker a moment later.
    refetchInterval: (query: { state: { data?: ForgeConnection[] } }) =>
      query.state.data?.some((c) => c.state === "unchecked") ? 2000 : false,
  }));
  // Forges an admin set up for signing in (ADR 0031); without any, connecting means pasting a token.
  const apps = createQuery(() => ({
    queryKey: ["forge-apps-available"],
    queryFn: () => api<AvailableForgeApp[]>("/forge-apps/available"),
  }));
  let choosing = $state(false);
  /** A forge set up for sign-in that the person signs in to from its own prompt. */
  let signingInTo = $state<AvailableForgeApp | null>(null);
  const unconnected = $derived(unconnectedApps(apps.data ?? [], connections.data ?? []));
  let adding = $state(false);
  let replacing = $state<ForgeConnection | null>(null);
  let picking = $state<ForgeConnection | null>(null);
  let removing = $state<ForgeConnection | null>(null);
  let removeRepositories = $state(false);
  let managingPullRequests = $state<ForgeConnection | null>(null);

  const refresh = createMutation(() => ({
    mutationFn: (id: string) => api(`/forge-connections/${id}/refresh`, { method: "POST" }),
    onSuccess: async () => {
      toast.success(t("connections.refreshQueued"));
      await queryClient.invalidateQueries({ queryKey: ["forge-connections"] });
    },
    onError: (e: Error) =>
      toast.error(
        e instanceof ApiError && e.status === 429 ? t("errors.tooManyAttempts") : t("errors.actionFailed"),
      ),
  }));
  const remove = createMutation(() => ({
    mutationFn: (input: { id: string; repositories: boolean }) =>
      api(`/forge-connections/${input.id}?removeRepositories=${input.repositories ? "1" : "0"}`, {
        method: "DELETE",
      }),
    onSuccess: async () => {
      removing = null;
      await Promise.all([
        queryClient.invalidateQueries({ queryKey: ["forge-connections"] }),
        queryClient.invalidateQueries({ queryKey: ["repositories"] }),
      ]);
    },
    onError: (e: Error, input: { id: string; repositories: boolean }) => {
      stepUp.handled(e, () => remove.mutate(input));
    },
  }));

  function problemText(code: string | null): string {
    const known = KNOWN_PROBLEMS.find((p) => p === code);
    return known ? t(`connections.problems.${known}`) : t("connections.problemOther", { code: code ?? "" });
  }
</script>

<Card>
  <CardHeader title={t("connections.title")} description={t("connections.description")}>
    {#snippet actions()}
      {#if canEdit}
        <Button
          variant="primary"
          onclick={() => {
            if ((apps.data ?? []).length > 0) choosing = true;
            else adding = true;
          }}
        >
          <Plus aria-hidden="true" class="size-4" />
          {t("connections.add")}
        </Button>
      {/if}
    {/snippet}
  </CardHeader>
  {#if !canEdit}<p class="px-5 pb-3 text-sm text-muted-foreground">{t("connections.viewerHint")}</p>{/if}
  <QueryStatus query={connections} />
  {#if connections.data && connections.data.length === 0}
    <p class="px-5 pb-5 text-muted-foreground">{t("connections.empty")}</p>
  {/if}
  <!-- A forge set up for sign-in is not a connection: the person still signs in to it once (ADR 0031). -->
  {#if canEdit && connections.data}
    {#each unconnected as a (a.id)}
      <div class="flex flex-wrap items-center gap-3 border-t px-5 py-3" data-testid="forge-not-connected">
        <p class="min-w-0 flex-[1_1_18rem] text-sm">
          {t("connections.notConnectedYet", {
            forge: t(`repository.writeAccess.forgeNames.${a.forgeKind}`),
            host: forgeHost(a.webBaseUrl),
          })}
        </p>
        <Button onclick={() => (signingInTo = a)}>
          {t("connections.signIn.with", { forge: t(`repository.writeAccess.forgeNames.${a.forgeKind}`) })}
        </Button>
      </div>
    {/each}
  {/if}
  <ul>
    {#each connections.data ?? [] as c (c.id)}
      <li class="grid gap-2 border-t px-5 py-3" data-testid="forge-connection">
        <div class="flex flex-wrap items-start gap-3">
          <div class="min-w-0 flex-[1_1_18rem]">
            <div class="flex flex-wrap items-center gap-2">
              <span class="font-medium">{t(`repository.writeAccess.forgeNames.${c.forgeKind}`)}</span>
              <span class="font-mono text-sm break-all text-muted-foreground">{c.webBaseUrl}</span>
              <Badge tone="neutral">
                {c.authMethod === "sign-in" ? t("connections.authSignIn") : t("connections.authToken")}
              </Badge>
            </div>
            <div class="mt-0.5 text-sm" aria-live="polite">
              {#if c.state === "unchecked"}
                <span class="text-muted-foreground">{t("connections.stateUnchecked")}</span>
              {:else if c.state === "ok"}
                <span>{t("connections.stateOk", { login: c.accountLogin ?? "" })}</span>
                <span class="text-muted-foreground">
                  · {t("connections.repositoryCount", { count: c.repositories })}
                  {#if c.lastCheckedAt}· {t("connections.lastChecked", { when: formatRelative(c.lastCheckedAt) })}{/if}
                </span>
              {:else}
                <span class="text-critical">{t("connections.stateFailed")}: {problemText(c.problem)}</span>
              {/if}
            </div>
            {#if c.broadToken}
              <div class="mt-1 flex items-start gap-1.5 text-[13px] text-medium">
                <TriangleAlert aria-hidden="true" class="mt-0.5 size-3.5 flex-none" />{c.pullRequests
                  ? t("connections.broadTokenWrite")
                  : t("connections.broadToken")}
              </div>
            {/if}
            <div class="mt-1 text-sm text-muted-foreground" data-testid="connection-pull-requests">
              {c.pullRequests ? t("connections.pullRequests.stateOn") : t("connections.pullRequests.stateOff")}
            </div>
          </div>
          {#if canEdit || c.pullRequests}
            <!-- Viewers may still switch their own pull requests off. -->
            <Button
              variant="secondary"
              class="h-9"
              aria-label={t("connections.pullRequests.manageLabel", { account: c.accountLogin ?? c.webBaseUrl })}
              onclick={() => (managingPullRequests = c)}
            >
              <GitPullRequest aria-hidden="true" class="size-4" />
              {t("connections.pullRequests.manage")}
            </Button>
          {/if}
          {#if canEdit}
            <Button disabled={c.state !== "ok"} onclick={() => (picking = c)}>
              <ListChecks aria-hidden="true" class="size-4" />
              {t("connections.choose")}
            </Button>
            <Button
              variant="secondary"
              class="h-9"
              disabled={refresh.isPending || c.state === "unchecked"}
              onclick={() => refresh.mutate(c.id)}
            >
              <RefreshCw aria-hidden="true" class="size-4" />
              {t("connections.refresh")}
            </Button>
            {#if c.authMethod === "sign-in" && c.state === "failed" && (apps.data ?? []).length > 0}
              <Button variant="secondary" class="h-9" onclick={() => (choosing = true)}>
                {t("connections.signIn.again")}
              </Button>
            {/if}
            <Button
              variant="ghost"
              class="h-9 px-2.5"
              aria-label={`${t("connections.replaceToken")}: ${c.webBaseUrl}`}
              title={t("connections.replaceToken")}
              onclick={() => (replacing = c)}
            >
              <KeyRound aria-hidden="true" class="size-4" />
            </Button>
          {/if}
          <Button
            variant="destructive"
            class="h-9 px-2.5"
            aria-label={`${t("connections.remove")}: ${c.webBaseUrl}`}
            title={t("connections.remove")}
            onclick={() => {
              removeRepositories = false;
              removing = c;
            }}
          >
            <Trash2 aria-hidden="true" class="size-4" />
          </Button>
        </div>
      </li>
    {/each}
  </ul>
</Card>

{#if isAdmin(me)}<SignInAppsCard {me} />{/if}

{#if signingInTo}
  <SignInDialog
    apps={[signingInTo]}
    onClose={() => (signingInTo = null)}
    onUseToken={() => {
      signingInTo = null;
      adding = true;
    }}
  />
{/if}
{#if choosing}
  <SignInDialog
    apps={apps.data ?? []}
    onClose={() => (choosing = false)}
    onUseToken={() => {
      choosing = false;
      adding = true;
    }}
  />
{/if}
{#if adding}
  <AddConnectionDialog
    {me}
    onClose={() => (adding = false)}
    onDone={() => {
      adding = false;
    }}
  />
{/if}
{#if replacing}
  {#key replacing.id}
    <AddConnectionDialog {me} replacing={replacing} onClose={() => (replacing = null)} onDone={() => (replacing = null)} />
  {/key}
{/if}
{#if managingPullRequests}
  {#key managingPullRequests.id}
    <PullRequestsDialog
      connection={managingPullRequests}
      apps={apps.data ?? []}
      email={me.user.email}
      onClose={() => (managingPullRequests = null)}
    />
  {/key}
{/if}
{#if picking}
  {#key picking.id}
    <RepositoryPicker connection={picking} email={me.user.email} onClose={() => (picking = null)} />
  {/key}
{/if}
<ConfirmDialog
  open={removing !== null}
  title={t("connections.removeTitle", { forge: removing?.webBaseUrl ?? "" })}
  description={t("connections.removeDescription")}
  confirmLabel={t("connections.remove")}
  pending={remove.isPending}
  error={remove.isError && !stepUp.open ? t("errors.actionFailed") : null}
  onConfirm={() => {
    if (removing) remove.mutate({ id: removing.id, repositories: removeRepositories });
  }}
  onClose={() => (removing = null)}
>
  <label class="flex items-start gap-2 text-sm">
    <Checkbox class="mt-0.5" bind:checked={removeRepositories} />
    {t("connections.removeRepositories")}
  </label>
</ConfirmDialog>
<StepUpPrompt {stepUp} email={me.user.email} />
