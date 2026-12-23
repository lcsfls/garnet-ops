<script lang="ts" module>
  import type { MessageKey } from "../../i18n.svelte.ts";
  import type { RepositoryRow } from "../../types.ts";

  const ACCESS_LABELS = {
    none: "repositories.accessPublic",
    "https-token": "repositories.accessToken",
    "ssh-deploy-key": "repositories.accessDeployKey",
    connection: "repositories.accessConnection",
  } as const satisfies Record<RepositoryRow["authKind"], MessageKey>;

  type BulkResult = {
    created: { id: string; name: string; url: string; scanId: string }[];
    skipped: { url: string; reason: "duplicate" }[];
  };
</script>

<script lang="ts">
  import { ListChecks } from "@lucide/svelte";
  import { createMutation, createQuery, useQueryClient } from "@tanstack/svelte-query";
  import { ApiError, api } from "../../api.ts";
  import { t } from "../../i18n.svelte.ts";
  import { BULK_LIMIT, parseUrlList } from "../../repo-urls.ts";
  import { forgeHost, unconnectedApps } from "../../forge-sign-in.ts";
  import type { AvailableForgeApp, ForgeConnection } from "../../types.ts";
  import { href } from "../../url.ts";
  import RepositoryPicker from "../settings/connections/RepositoryPicker.svelte";
  import SignInDialog from "../settings/connections/SignInDialog.svelte";
  import Alert from "../ui/Alert.svelte";
  import Button from "../ui/Button.svelte";
  import Dialog from "../ui/Dialog.svelte";
  import DialogFooter from "../ui/DialogFooter.svelte";
  import Field from "../ui/Field.svelte";
  import Radio from "../ui/Radio.svelte";
  import TextAreaField from "../ui/TextAreaField.svelte";
  import DeployKeyInstructions from "./DeployKeyInstructions.svelte";

  /** `email` is the person's, for the sign-in the picker may ask for again. */
  let { open, onClose, email }: { open: boolean; onClose: () => void; email: string } = $props();

  const queryClient = useQueryClient();
  /** Several https:// repositories at once, all with the same access. */
  let many = $state(false);
  let urlList = $state("");
  let access = $state<RepositoryRow["authKind"]>("none");
  /** Set after an SSH repository was added: the key the user now adds to the forge. */
  let created = $state<{ id: string; deployPublicKey: string } | null>(null);
  /** Set after several repositories were added and some were already connected. */
  let bulkResult = $state<BulkResult | null>(null);
  let error = $state<string | null>(null);
  let fieldErrors = $state<Record<string, string>>({});
  const urls = $derived(parseUrlList(urlList));

  /**
   * The person's connected accounts (ADR 0030): a repository on one of their forges is best chosen from the account's own
   * list, which uses the account's token and keeps the repository private to them until it is shared.
   */
  const connections = createQuery(() => ({
    queryKey: ["forge-connections"],
    queryFn: () => api<ForgeConnection[]>("/forge-connections"),
    enabled: open,
    // A new account is checked by the worker within seconds; its list should appear without reopening the dialog.
    refetchInterval: (query: { state: { data?: ForgeConnection[] } }) =>
      query.state.data?.some((c) => c.state === "unchecked") ? 2000 : false,
  }));
  // Forges set up for signing in (ADR 0031): where the person has no account connected yet, one sign-in connects it.
  const apps = createQuery(() => ({
    queryKey: ["forge-apps-available"],
    queryFn: () => api<AvailableForgeApp[]>("/forge-apps/available"),
    enabled: open,
  }));
  const unconnected = $derived(connections.data ? unconnectedApps(apps.data ?? [], connections.data) : []);
  let signingInTo = $state<AvailableForgeApp | null>(null);
  function signInTo(app: AvailableForgeApp) {
    signingInTo = app;
    onClose();
  }
  const all = $derived(connections.data ?? []);
  const usable = $derived(all.filter((c) => c.state === "ok"));
  /** The account the picker is open for; it outlives this dialog, which closes when the picker opens. */
  let picking = $state<ForgeConnection | null>(null);
  let url = $state("");
  const hostOf = (value: string): string | null => {
    const text = value.trim();
    // An SCP-style address (git@host:team/app.git) names its host before the colon.
    const scp = /^[^@/\s]+@([^:/\s]+):/.exec(text);
    if (scp) return (scp[1] as string).toLowerCase();
    try {
      return new URL(text).hostname.toLowerCase();
    } catch {
      return null;
    }
  };
  const accountName = (c: ForgeConnection) => {
    const host = hostOf(c.webBaseUrl) ?? c.webBaseUrl;
    return c.accountLogin ? `${c.accountLogin}, ${host}` : host;
  };
  /** A connected account on the forge of the typed address. */
  const matching = $derived.by(() => {
    const host = hostOf(url);
    return host ? (usable.find((c) => hostOf(c.webBaseUrl) === host) ?? null) : null;
  });
  function pickFrom(connection: ForgeConnection) {
    picking = connection;
    onClose();
  }

  function fail(e: unknown, sent: string[] = []) {
    if (!(e instanceof ApiError)) {
      error = t("errors.network");
      return;
    }
    if (e.code === "duplicate") {
      error = t("repositories.errorDuplicate");
      return;
    }
    if (e.code === "auth-mismatch") {
      const ssh = (e.problem as { urls?: string[] } | null)?.urls;
      error = ssh?.length
        ? t("repositories.errorSshMany", { urls: ssh.join(", ") })
        : t("repositories.errorAuthMismatch");
      return;
    }
    if (e.status === 422) {
      const errors: Record<string, string> = {};
      for (const x of e.problem?.errors ?? []) {
        const [field, index] = x.path.split(".");
        if (!field || errors[field]) continue;
        const url = field === "urls" && index !== undefined ? sent[Number(index)] : undefined;
        errors[field] = url ? t("repositories.errorUrlInvalid", { url }) : x.message;
      }
      fieldErrors = errors;
      error = t("repositories.errorInvalid");
      return;
    }
    error = t("errors.generic");
  }

  const create = createMutation(() => ({
    mutationFn: (body: unknown) =>
      api<{ id: string; scanId: string | null; deployPublicKey: string | null }>("/repositories", {
        method: "POST",
        body,
      }),
    onSuccess: async (result: { id: string; scanId: string | null; deployPublicKey: string | null }) => {
      await queryClient.invalidateQueries();
      if (result.deployPublicKey) created = { id: result.id, deployPublicKey: result.deployPublicKey };
      else onClose();
    },
    onError: (e: Error) => fail(e),
  }));

  const createMany = createMutation(() => ({
    mutationFn: (body: { urls: string[] } & Record<string, unknown>) =>
      api<BulkResult>("/repositories/bulk", { method: "POST", body }),
    onSuccess: async (result: BulkResult) => {
      await queryClient.invalidateQueries();
      if (result.skipped.length > 0) bulkResult = result;
      else onClose();
    },
    onError: (e: Error, body: { urls: string[] } & Record<string, unknown>) => fail(e, body.urls),
  }));

  $effect(() => {
    if (!open) {
      error = null;
      fieldErrors = {};
      access = "none";
      many = false;
      urlList = "";
      created = null;
      bulkResult = null;
      url = "";
    }
  });

  const firstScan = createMutation(() => ({
    mutationFn: (id: string) => api(`/repositories/${id}/scans`, { method: "POST" }),
    onSuccess: async () => {
      await queryClient.invalidateQueries({ queryKey: ["repositories"] });
      onClose();
    },
    onError: () => {
      error = t("errors.generic");
    },
  }));

  function switchMode(next: boolean) {
    many = next;
    error = null;
    fieldErrors = {};
    // Deploy keys are created per repository, so the list offers public access and tokens only.
    if (next && access === "ssh-deploy-key") access = "none";
  }

  function submit(event: SubmitEvent) {
    event.preventDefault();
    const form = new FormData(event.currentTarget as HTMLFormElement);
    const optional = (key: string) => String(form.get(key) ?? "").trim() || undefined;
    const auth =
      access === "https-token" ? { kind: "https-token", token: String(form.get("token")) } : { kind: access };
    error = null;
    fieldErrors = {};
    if (!many) {
      create.mutate({
        url: String(form.get("url")).trim(),
        name: optional("name"),
        branch: optional("branch"),
        auth,
      });
      return;
    }
    if (urls.length === 0) {
      fieldErrors = { urls: t("repositories.errorUrlsEmpty") };
      return;
    }
    if (urls.length > BULK_LIMIT) {
      fieldErrors = { urls: t("repositories.errorUrlsTooMany", { max: BULK_LIMIT }) };
      return;
    }
    createMany.mutate({ urls, branch: optional("branch"), auth });
  }

  const pending = $derived(create.isPending || createMany.isPending);
  const kinds = $derived(
    many ? (["none", "https-token"] as const) : (["none", "https-token", "ssh-deploy-key"] as const),
  );
  // One dialog whose content follows the step: the form, the new deploy key, or the result of a list.
  const title = $derived(
    created
      ? t("repositories.deployKeyAddedTitle")
      : bulkResult
        ? t("repositories.bulkResultTitle")
        : t("repositories.addTitle"),
  );
  const description = $derived(
    created
      ? t("repositories.deployKeyAddedDescription")
      : bulkResult
        ? undefined
        : t("repositories.addDescription"),
  );
</script>

<Dialog {open} {onClose} {title} {description}>
  {#if created}
    {@const added = created}
    <div class="grid gap-4">
      {#if error}<Alert tone="error">{error}</Alert>{/if}
      <DeployKeyInstructions publicKey={added.deployPublicKey} />
      <DialogFooter>
        <Button variant="secondary" onclick={onClose}>{t("repositories.later")}</Button>
        <Button variant="primary" disabled={firstScan.isPending} onclick={() => firstScan.mutate(added.id)}>
          {firstScan.isPending ? t("common.loading") : t("repositories.startFirstScan")}
        </Button>
      </DialogFooter>
    </div>
  {:else if bulkResult}
    <div class="grid gap-4">
      <p>{t("repositories.bulkAdded", { count: bulkResult.created.length })}</p>
      <div class="grid gap-1.5">
        <p class="text-sm font-medium">{t("repositories.bulkSkipped")}</p>
        <ul class="grid gap-1 font-mono text-sm break-all text-muted-foreground">
          {#each bulkResult.skipped as s (s.url)}
            <li>{s.url}</li>
          {/each}
        </ul>
      </div>
      <DialogFooter>
        <Button onclick={onClose}>{t("common.close")}</Button>
      </DialogFooter>
    </div>
  {:else}
    <form class="grid gap-4" onsubmit={submit} novalidate={many}>
      {#if error}<Alert tone="error">{error}</Alert>{/if}
      <!-- From a connected account (ADR 0030): a list to choose from instead of an address and a token. -->
      <section class="grid gap-2 rounded-md border px-3.5 py-3" data-testid="add-from-account">
        <h3 class="font-medium">{t("repositories.fromAccountTitle")}</h3>
        {#if all.length > 0 || unconnected.length > 0}
          <p class="text-sm text-muted-foreground">{t("repositories.fromAccountText")}</p>
          <div class="flex flex-wrap gap-2">
            {#each usable as connection (connection.id)}
              <Button onclick={() => pickFrom(connection)}>
                <ListChecks aria-hidden="true" class="size-4" />
                {t("repositories.fromAccountChoose", { account: accountName(connection) })}
              </Button>
            {/each}
          </div>
          <!-- An account that is still being checked or whose check failed is named, never left out silently. -->
          {#each all.filter((c) => c.state !== "ok") as connection (connection.id)}
            <p class="text-sm" data-testid="add-from-account-state">
              {connection.state === "unchecked"
                ? t("repositories.fromAccountChecking", { account: accountName(connection) })
                : t("repositories.fromAccountFailed", { account: accountName(connection) })}
              <a class="link" href={href("/settings", { section: "accounts" })} onclick={onClose}
                >{t("repositories.fromAccountOpen")}</a
              >
            </p>
          {/each}
          {#each unconnected as app (app.id)}
            <div class="flex flex-wrap items-center gap-2" data-testid="add-from-account-sign-in">
              <p class="text-sm">
                {t("connections.notConnectedYet", {
                  forge: t(`repository.writeAccess.forgeNames.${app.forgeKind}`),
                  host: forgeHost(app.webBaseUrl),
                })}
              </p>
              <Button onclick={() => signInTo(app)}>
                {t("connections.signIn.with", { forge: t(`repository.writeAccess.forgeNames.${app.forgeKind}`) })}
              </Button>
            </div>
          {/each}
        {:else}
          <p class="text-sm text-muted-foreground">
            {t("repositories.fromAccountNone")}
            <a class="link" href={href("/settings", { section: "accounts" })} onclick={onClose}
              >{t("repositories.fromAccountConnect")}</a
            >
          </p>
        {/if}
      </section>
      <p class="text-sm font-medium text-muted-foreground">{t("repositories.orAddress")}</p>
      {#if many}
        <TextAreaField
          label={t("repositories.urls")}
          hint={t("repositories.urlsHint", { max: BULK_LIMIT })}
          error={fieldErrors.urls}
          name="urls"
          rows={6}
          bind:value={urlList}
          autocomplete="off"
          spellcheck={false}
          class="font-mono text-sm"
        />
      {:else}
        <Field
          label={t("repositories.url")}
          hint={t("repositories.urlHint")}
          error={fieldErrors.url}
          name="url"
          bind:value={url}
          required
          autocomplete="off"
          spellcheck={false}
          class="font-mono"
        />
        {#if matching}
          {@const account = matching}
          <div class="grid gap-2" data-testid="url-on-connection">
            <Alert tone="info">{t("repositories.urlOnConnection", { account: accountName(account) })}</Alert>
            <div>
              <Button onclick={() => pickFrom(account)}>
                <ListChecks aria-hidden="true" class="size-4" />
                {t("repositories.fromAccountChoose", { account: accountName(account) })}
              </Button>
            </div>
          </div>
        {/if}
      {/if}
      <div>
        <button
          type="button"
          class="link text-sm font-medium"
          onclick={() => switchMode(!many)}
        >
          {many ? t("repositories.addOne") : t("repositories.addSeveral")}
        </button>
      </div>
      {#if !many}
        <Field
          label={t("repositories.name")}
          hint={t("repositories.nameHint")}
          error={fieldErrors.name}
          name="name"
          maxlength={120}
        />
      {/if}
      <Field
        label={t("repositories.branch")}
        hint={t("repositories.branchHint")}
        error={fieldErrors.branch}
        name="branch"
        maxlength={200}
        spellcheck={false}
        class="font-mono"
      />
      <fieldset class="grid gap-2">
        <legend class="mb-1.5 text-sm font-medium">{t("repositories.access")}</legend>
        {#each kinds as kind (kind)}
          <label class="flex items-center gap-2.5">
            <Radio name="access" value={kind} checked={access === kind} onchange={() => (access = kind)} />
            {t(ACCESS_LABELS[kind])}
          </label>
        {/each}
      </fieldset>
      {#if access === "https-token"}
        <Field
          label={t("repositories.token")}
          hint={many ? t("repositories.tokenHintMany") : t("repositories.tokenHint")}
          error={fieldErrors.auth}
          name="token"
          type="password"
          required
          minlength={8}
          maxlength={500}
          autocomplete="off"
        />
      {/if}
      <DialogFooter>
        <Button variant="secondary" onclick={onClose}>{t("repositories.cancel")}</Button>
        <Button variant="primary" type="submit" disabled={pending}>
          {pending
            ? t("common.loading")
            : many
              ? t("repositories.submitMany", { count: urls.length })
              : access === "ssh-deploy-key"
                ? t("repositories.submitKey")
                : t("repositories.submit")}
        </Button>
      </DialogFooter>
    </form>
  {/if}
</Dialog>
{#if signingInTo}
  <SignInDialog
    apps={[signingInTo]}
    onClose={() => (signingInTo = null)}
    onUseToken={() => {
      signingInTo = null;
      window.location.assign(href("/settings", { section: "accounts" }));
    }}
  />
{/if}
{#if picking}
  {#key picking.id}
    <RepositoryPicker connection={picking} {email} onClose={() => (picking = null)} />
  {/key}
{/if}
