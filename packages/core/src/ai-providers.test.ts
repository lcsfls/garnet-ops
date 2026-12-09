import { describe, expect, it } from "vitest";
import {
  AI_PROVIDERS,
  chatModelsOf,
  isEmbeddingModel,
  isProviderHost,
  providerOf,
  providerRequestExtras,
} from "./ai-providers.ts";

describe("hosted model providers (ADR 0055)", () => {
  it("knows a provider by its address over https, and nothing that only looks like it", () => {
    expect(providerOf(AI_PROVIDERS.hetzner.baseUrl)).toBe("hetzner");
    expect(providerOf(" https://INFERENCE.hetzner.com/v1/ ")).toBe("hetzner");
    for (const address of [
      "http://inference.hetzner.com/v1",
      "https://inference.hetzner.com:8443/v1",
      "https://inference.hetzner.com.example.test/v1",
      "https://example.test/inference.hetzner.com/v1",
      "https://user@inference.hetzner.com/v1",
      "https://llm.example.lan/v1",
      "not an address",
      "",
      null,
      undefined,
    ]) {
      expect(providerOf(address), String(address)).toBeNull();
    }
  });

  it("knows a provider's host under any scheme", () => {
    expect(isProviderHost("inference.hetzner.com")).toBe(true);
    expect(isProviderHost("Inference.Hetzner.com")).toBe(true);
    expect(isProviderHost("inference.hetzner.com.example.test")).toBe(false);
  });

  it("asks a known provider's reasoning models for the least reasoning, and sends an unknown server nothing extra", () => {
    expect(providerRequestExtras("hetzner")).toEqual({ reasoning_effort: "low" });
    expect(providerRequestExtras(null)).toEqual({});
  });

  it("offers the chat models of a provider's list once each", () => {
    // The list as the provider answers it: second names in lower case, and an embedding model.
    const listed = [
      "Aleph-Alpha/Kolibri-1",
      "BAAI/bge-m3",
      "baai/bge-m3",
      "z-ai/glm-5.3",
      "z-ai/glm-5.3-flash",
      "zai-org/GLM-5.3",
      "zai-org/GLM-5.3-Flash",
    ];
    expect(chatModelsOf("hetzner", listed)).toEqual([
      "Aleph-Alpha/Kolibri-1",
      "zai-org/GLM-5.3",
      "zai-org/GLM-5.3-Flash",
    ]);
    // Whatever order the list comes in.
    expect(chatModelsOf("hetzner", [...listed].reverse())).toEqual(chatModelsOf("hetzner", listed));
    // A model listed only in lower case stays.
    expect(chatModelsOf("hetzner", ["org/new-model"])).toEqual(["org/new-model"]);
    // A customer's own server is shown as it answers.
    expect(chatModelsOf(null, ["nomic-embed-text", "qwen3-coder-30b"])).toEqual([
      "nomic-embed-text",
      "qwen3-coder-30b",
    ]);
  });

  it("tells an embedding model by its name", () => {
    for (const id of [
      "BAAI/bge-m3",
      "nomic-embed-text",
      "text-embedding-3-small",
      "bge-reranker-v2",
      "e5-large",
    ])
      expect(isEmbeddingModel(id), id).toBe(true);
    for (const id of ["zai-org/GLM-5.3", "Aleph-Alpha/Kolibri-1", "qwen3-coder-30b", "embedded-systems-llm"])
      expect(isEmbeddingModel(id), id).toBe(false);
  });
});
