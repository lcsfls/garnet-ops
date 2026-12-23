import { describe, expect, it } from "vitest";
import { forgeHost, unconnectedApps } from "./forge-sign-in.ts";
import type { AvailableForgeApp, ForgeConnection } from "./types.ts";

const app = (id: string, webBaseUrl: string) =>
  ({ id, forgeKind: "forgejo", webBaseUrl, flow: "code" }) as AvailableForgeApp;
const connection = (webBaseUrl: string) => ({ webBaseUrl }) as ForgeConnection;

describe("forges set up for sign-in without the person's account", () => {
  it("leaves out a forge the person has an account connected on, whatever its state", () => {
    const apps = [app("a", "https://git.example.com"), app("b", "https://github.com")];
    expect(unconnectedApps(apps, []).map((a) => a.id)).toEqual(["a", "b"]);
    expect(unconnectedApps(apps, [connection("https://github.com")]).map((a) => a.id)).toEqual(["a"]);
    expect(unconnectedApps(apps, [connection("https://GIT.example.com/")]).map((a) => a.id)).toEqual(["b"]);
    // Another port is another forge.
    expect(unconnectedApps(apps, [connection("https://git.example.com:8443")]).map((a) => a.id)).toEqual([
      "a",
      "b",
    ]);
  });

  it("reads the host of an address", () => {
    expect(forgeHost("https://git.example.com/sub")).toBe("git.example.com");
    expect(forgeHost("not an address")).toBe("not an address");
  });
});
