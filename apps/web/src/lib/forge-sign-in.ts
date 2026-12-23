import type { AvailableForgeApp, ForgeConnection } from "./types.ts";

/** The host of a forge address, or the address itself when it is not one. */
export function forgeHost(address: string): string {
  try {
    return new URL(address).host.toLowerCase();
  } catch {
    return address;
  }
}

/**
 * The forges set up for signing in (ADR 0031) where the person has no connected account yet. Registering a forge for sign-in
 * connects nobody's account; this is what is left to do.
 */
export function unconnectedApps(apps: readonly AvailableForgeApp[], connections: readonly ForgeConnection[]) {
  const connected = new Set(connections.map((c) => forgeHost(c.webBaseUrl)));
  return apps.filter((a) => !connected.has(forgeHost(a.webBaseUrl)));
}
