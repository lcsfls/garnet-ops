# ADR 0055: A hosted model provider by name (Hetzner Inference), and AI triage across the product

- Status: accepted (2026-12-09)
- Date: 2026-12-09
- Decided by: maintainer (asked for Hetzner's new inference service with model list, model choice and a stored key, and for
  the AI features to be more prominent on the overview and present throughout)
- Builds on: ADR 0013 (AI triage with an OpenAI-compatible model, the address rules and the confirmation for an address outside
  the network), ADR 0004 (vault), AGENTS.md rules 1 to 3 and 6

## Context

ADR 0013 built AI triage for the customer's own model server and already allows an address outside the network: https only, and
only after an admin confirmed, per host, that finding data may be sent there. Customers without a GPU had nothing to point it
at. Since 1 December 2026 Hetzner sells inference for open-weight models from its own data centres in Germany and Finland,
behind an OpenAI-compatible API (`https://inference.hetzner.com/v1`), paid per token with a token from the Hetzner Console. For
the customers GarnetOps is built for (EU, often already at Hetzner) it is the obvious hosted choice.

Used through the generic form it half works:

- its chat models reason before they answer, the reasoning counts towards `max_tokens`, and the default level is the highest: at
  GarnetOps's default answer length the answer comes out empty, and the product called that "the answer could not be read";
- its model list names models twice and includes an embedding model that cannot answer;
- a used-up spending cap and a busy server are both HTTP 429, and "try again in a moment" is wrong for the first;
- on a server that cannot resolve public names, the address was stored as "not checked yet" without the confirmation.

Separately, AI triage was one button deep inside a finding. Nothing on the overview or in the lists said that a model is
connected, what it suggested, or what nobody asked about yet.

## Decision

### 1. A provider is a preset, not a second client

`packages/core/src/ai-providers.ts` names what GarnetOps knows about a hosted service: its address, where its key is made, and
what its models need. The provider is derived from the stored address (https, the provider's host, the default port); nothing
new is stored and there is no migration. Everything else is ADR 0013 unchanged: the worker makes every call with the same
client, the key is sealed and only the worker opens it, TLS is verified, redirects are not followed.

- **The confirmation is not weakened, it is asked earlier.** A provider known by name is outside the network by what it is: the
  API asks for the confirmation at once, without waiting for a resolver, and the form shows it as soon as the preset is chosen.
  Plain http to the provider's host is refused. The worker still decides on every connection.
- **The request.** For a known provider the worker adds `reasoning_effort: "low"`, the lowest level every one of its chat models
  takes. An unknown server gets the plain request as before, because it may refuse a field it does not know.
- **The form** proposes a longer answer (4096 tokens) for the preset and says why, calls the key what the provider calls it,
  links to where it is made, and turns the loaded model list into a list to choose from: chat models only, each once.
- **Two new reasons instead of two wrong ones:** `no-answer` (the answer length was used up before any text was written) and
  `quota-exceeded` (HTTP 429 from a known provider without a `Retry-After` header: the spending cap, where waiting a minute does
  not help). The response body is still never read to tell errors apart.
- **What GarnetOps says about the provider** is what the provider states (where it processes, that it stores nothing), marked
  as the provider's statement and the customer's contract with it. GarnetOps includes no key, resells nothing and is not a party.

### 2. AI triage is shown where findings are shown

- `GET /api/v1/ai/summary`: whether a model can be asked, how many open critical and high findings have a finished suggestion,
  what the suggestions say (likely, unlikely, unknown), the newest of them with the start of the model's summary, and the
  findings nobody asked about yet. Within the repositories the person sees.
- **Overview:** a card with exactly that, and one button, **Triage the next N** (at most 10). It asks about one finding at a
  time from the open page, through the same request a person makes on a finding: every limit, the audit entry and the role
  check are those of that request, nothing runs once the page is closed, and three failures in a row stop it. Without a model
  the card says so and leads an admin to the settings.
- **Findings:** each row carries the suggestion in words ("AI: likely exploitable"), and a filter shows the findings by
  suggestion, or those without one. The filter also applies to the counts and the export.

### 3. A suggestion stays a suggestion

Rule 1 stands: model output is untrusted. A suggestion is text next to a finding, labelled as the model's. It has no colour of
its own, is never green, and changes no state, severity, grade, gate, notification or report. Sorting and counting by it is
offered; deciding by it is the person's.

## Not decided here

- Other hosted providers. The preset table has one entry; adding one is an ADR line and a test, not a redesign.
- Asking in the background (a queue that works while nobody watches). It needs its own limits and its own cost control.
- Embeddings, the provider's other API styles, images.
- The suggestion on the situation page and the package list.

## Threat model

| Threat | Impact | Mitigation |
| --- | --- | --- |
| A hosted model makes sending data outside the default | Finding data leaves the network without a decision | Off by default as before; the preset fills in an address and nothing else; the per-host confirmation is mandatory and asked for earlier; the warning "Findings leave your network" stays on the settings, in every conversation and on the overview card |
| The provider's token leaks | Somebody spends the customer's money | Sealed in the vault, opened by the worker only, never in an answer, a log, an error or the audit log (ADR 0004, 0013); the form recommends a spending cap at the provider |
| A page that asks about many findings | Cost and load nobody chose | One click asks about at most 10, one at a time, while the page is open, within the per-person and per-organisation limits; three failures in a row stop it; a used-up cap is named as that |
| A suggestion is taken for a result | A finding is dismissed because a model said "unlikely" | Words, not colours; "AI" on every mark; no state, grade or gate reads it; the filter is a view |
| A hostile address that looks like the provider | Extra request fields or trust go to the wrong server | The provider is matched on the exact host over https with the default port; the match adds one harmless request field and nothing else; trust decisions stay with the address rules of ADR 0013 |
| The model's summary on the overview | Markup or script from model output | Stored sanitised, cut to 240 characters, rendered as text |
| Another organisation, or a private repository | Suggestions leak | The summary and the list filter by organisation and by what the person sees (ADR 0030); tested |

## Consequences

- API (additive): `provider` on `GET /ai/settings` and the thread answer; `GET /ai/summary`; `ai` on each finding of
  `GET /findings`; the filter `triage` on the list, the counts and the export; two more error codes.
- No migration. No new dependency: the provider speaks the API the worker already speaks.
- `docs/ai.md` describes the preset and the overview card.
