import { afterEach, describe, expect, inject, it, vi } from "vitest";

import { createRecordingFetch, createSyntheticRepository } from "../../test/fixtures/tuf-repository.js";
import { TrustedRootProvider } from "./tuf.js";

const TARGET_NAME = "trusted_root.json";
const corpus = inject("corpus");
const targetBytes = new TextEncoder().encode(corpus.productionRoot);

afterEach(() => {
  vi.unstubAllGlobals();
});

const providerOptions = (rootJson: string, fetch?: typeof globalThis.fetch) => ({
  metadataUrl: "https://repo.invalid/",
  targetBaseUrl: "https://repo.invalid/",
  initialRoot: rootJson,
  namespace: "test",
  disableCache: true,
  ...(fetch ? { fetch } : {}),
});

describe("TrustedRootProvider fetch injection", () => {
  it("serves the vendored production trusted root through the injected fetch", async () => {
    const repo = await createSyntheticRepository(TARGET_NAME, targetBytes);
    const globalFetch = vi.fn(() => {
      throw new Error("global fetch must not be called");
    });
    vi.stubGlobal("fetch", globalFetch);

    const { fetch, requested } = createRecordingFetch(repo.files);
    const provider = new TrustedRootProvider(providerOptions(repo.rootJson, fetch));

    const trustedRoot = await provider.getTrustedRoot();

    expect(trustedRoot).toEqual(JSON.parse(corpus.productionRoot));
    expect(requested).toContain("2.root.json");
    expect(requested).toContain("timestamp.json");
    expect(requested.some((name) => name.endsWith("snapshot.json"))).toBe(true);
    expect(requested.some((name) => name.endsWith("targets.json"))).toBe(true);
    expect(requested.some((name) => name.endsWith(TARGET_NAME))).toBe(true);
    expect(globalFetch).not.toHaveBeenCalled();
  });

  it("fails closed when the injected fetch aborts during the root walk", async () => {
    const repo = await createSyntheticRepository(TARGET_NAME, targetBytes);
    const { fetch, requested } = createRecordingFetch(repo.files, (name) => {
      if (name === "2.root.json") {
        throw new DOMException("aborted", "AbortError");
      }
      return undefined;
    });
    const provider = new TrustedRootProvider(providerOptions(repo.rootJson, fetch));

    await expect(provider.getTrustedRoot()).rejects.toThrow(
      "Failed to fetch trusted root via TUF: aborted",
    );
    await expect(provider.refreshTrustedRoot()).rejects.toThrow(
      "Failed to fetch trusted root via TUF: aborted",
    );
    expect(requested.filter((name) => name === "2.root.json")).toHaveLength(2);
  });

  it("uses globalThis.fetch when no fetch is injected", async () => {
    const repo = await createSyntheticRepository(TARGET_NAME, targetBytes);
    const { fetch, requested } = createRecordingFetch(repo.files);
    vi.stubGlobal("fetch", fetch);

    const provider = new TrustedRootProvider(providerOptions(repo.rootJson));
    const trustedRoot = await provider.getTrustedRoot();

    expect(trustedRoot).toEqual(JSON.parse(corpus.productionRoot));
    expect(requested.length).toBeGreaterThan(0);
  });
});
