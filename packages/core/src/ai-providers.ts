/**
 * Hosted model services GarnetOps knows by name (ADR 0055). A provider is a preset over the same OpenAI-compatible client as a
 * customer's own model server: its address, where its key is made, and what its models need to answer within the answer length.
 * Pure, and used by the web app too. Nothing here is a permission: an address outside the network still needs https and an
 * admin's confirmation (ADR 0013), whoever runs it.
 */
export const AI_PROVIDERS = {
  /** Hetzner Inference API: EU-hosted open-weight models behind an OpenAI-compatible API, paid per token. */
  hetzner: {
    name: "Hetzner Inference",
    host: "inference.hetzner.com",
    baseUrl: "https://inference.hetzner.com/v1",
    /** Where an Inference Token is made (Hetzner Console). */
    tokenUrl: "https://console.hetzner.com/create/inference-token",
    dataProtectionUrl: "https://docs.hetzner.com/ai/inference-api/data-protection/",
    /**
     * Its chat models reason before they answer, and the reasoning counts towards `max_tokens`: at the default (the highest
     * level) a short answer length is used up before any text is written. "low" is the lowest level every one of them takes.
     */
    reasoningEffort: "low",
    /** The answer length the form proposes instead of the default, for the same reason. */
    maxTokens: 4096,
  },
} as const;
export type AiProvider = keyof typeof AI_PROVIDERS;
export const AI_PROVIDER_IDS = Object.keys(AI_PROVIDERS) as AiProvider[];

/** The provider behind a base URL: https, the provider's host, the default port. Null for every other address. */
export function providerOf(baseUrl: string | null | undefined): AiProvider | null {
  if (!baseUrl) return null;
  let url: URL;
  try {
    url = new URL(baseUrl.trim());
  } catch {
    return null;
  }
  if (url.protocol !== "https:" || url.port !== "" || url.username || url.password) return null;
  const host = url.hostname.toLowerCase();
  return AI_PROVIDER_IDS.find((id) => AI_PROVIDERS[id].host === host) ?? null;
}

/** True for the host name of a provider, whatever the scheme or port around it. */
export const isProviderHost = (hostname: string): boolean =>
  AI_PROVIDER_IDS.some((id) => AI_PROVIDERS[id].host === hostname.toLowerCase());

/**
 * Fields added to a chat completion request for a provider. Only for a provider known by name: an unknown server may refuse a
 * field it does not know, so it gets the plain request.
 */
export function providerRequestExtras(provider: AiProvider | null): Record<string, string> {
  return provider ? { reasoning_effort: AI_PROVIDERS[provider].reasoningEffort } : {};
}

/** A model that turns text into vectors or ranks passages: it cannot answer a question. */
export const isEmbeddingModel = (id: string): boolean =>
  /(^|[/_.:-])(bge|e5|gte|embed|embedding|embeddings|rerank|reranker)([/_.:-]|$)/i.test(id);

/**
 * The models of a provider's list a person can choose for triage: no embedding models, and each model once. A provider may list
 * a model under a second, lower-case name; the name with capitals is the one its documentation uses, so it is the one kept.
 */
export function chatModelsOf(provider: AiProvider | null, ids: readonly string[]): string[] {
  if (!provider) return [...ids];
  const byName = new Map<string, string>();
  for (const id of ids) {
    if (isEmbeddingModel(id)) continue;
    const name = (id.split("/").pop() ?? id).toLowerCase();
    const kept = byName.get(name);
    if (!kept || (kept === kept.toLowerCase() && id !== id.toLowerCase())) byName.set(name, id);
  }
  return [...byName.values()].sort((a, b) => a.localeCompare(b));
}
