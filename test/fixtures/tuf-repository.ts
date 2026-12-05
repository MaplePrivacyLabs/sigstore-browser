// A signed, single-key TUF repository held in memory, for exercising the TUF client without
// a network. Signatures are real, made at runtime with a fixed test-only key (RFC 8032 test
// vector 1); nothing signed is checked in.
import {
  canonicalizeOLPC,
  hexToUint8Array,
  Uint8ArrayToBase64Url,
  Uint8ArrayToHex,
} from "@freedomofpress/crypto-browser";

export interface SyntheticRepository {
  /** The root.json to hand to the client as its trusted initial root. */
  rootJson: string;
  /** Repository files by path, for the recording fetch to serve. */
  files: Map<string, Uint8Array>;
}

export interface RecordingFetch {
  fetch: typeof globalThis.fetch;
  /** Paths requested so far, in order. */
  requested: string[];
}

const EXPIRES = "2099-01-01T00:00:00Z";

// RFC 8032 section 7.1, test vector 1: published keys, used for tests only.
const TEST_KEY = {
  secret: "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
  public: "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
};

const utf8 = (value: string) => new TextEncoder().encode(value);
const hex = (buffer: ArrayBuffer) => Uint8ArrayToHex(new Uint8Array(buffer));
const sha256 = async (bytes: Uint8Array) =>
  hex(await crypto.subtle.digest("SHA-256", new Uint8Array(bytes)));

/**
 * Signs a TUF repository serving `target` as `targetName`, with the given bytes.
 * The returned root is version 1; version 2 is absent, so the client's root walk stops there.
 */
export async function createSyntheticRepository(
  targetName: string,
  target: Uint8Array,
): Promise<SyntheticRepository> {
  const base64url = (value: string) => Uint8ArrayToBase64Url(hexToUint8Array(value));
  const privateKey = await crypto.subtle.importKey(
    "jwk",
    { kty: "OKP", crv: "Ed25519", d: base64url(TEST_KEY.secret), x: base64url(TEST_KEY.public) },
    "Ed25519",
    false,
    ["sign"],
  );
  const key = { keytype: "ed25519", scheme: "ed25519", keyval: { public: TEST_KEY.public } };
  const keyid = await sha256(utf8(canonicalizeOLPC(key)));
  const role = { keyids: [keyid], threshold: 1 };

  const sign = async (signed: Record<string, unknown>) => {
    const sig = await crypto.subtle.sign("Ed25519", privateKey, utf8(canonicalizeOLPC(signed)));
    return utf8(JSON.stringify({ signed, signatures: [{ keyid, sig: hex(sig) }] }));
  };
  const pin = async (version: number, raw: Uint8Array) => ({
    version,
    length: raw.length,
    hashes: { sha256: await sha256(raw) },
  });

  const root = {
    _type: "root",
    spec_version: "1.0.31",
    version: 1,
    expires: EXPIRES,
    keys: { [keyid]: key },
    roles: { root: role, timestamp: role, snapshot: role, targets: role },
    consistent_snapshot: true,
  };
  const rootRaw = await sign(root);

  const targetHash = await sha256(target);
  const targetsRaw = await sign({
    _type: "targets",
    spec_version: "1.0.31",
    version: 1,
    expires: EXPIRES,
    targets: { [targetName]: { length: target.length, hashes: { sha256: targetHash } } },
  });

  const snapshotRaw = await sign({
    _type: "snapshot",
    spec_version: "1.0.31",
    version: 1,
    expires: EXPIRES,
    meta: { "targets.json": await pin(1, targetsRaw) },
  });

  const timestampRaw = await sign({
    _type: "timestamp",
    spec_version: "1.0.31",
    version: 1,
    expires: EXPIRES,
    meta: { "snapshot.json": await pin(1, snapshotRaw) },
  });

  const files = new Map<string, Uint8Array>([
    ["root.json", rootRaw],
    ["1.snapshot.json", snapshotRaw],
    ["1.targets.json", targetsRaw],
    ["timestamp.json", timestampRaw],
    [`${targetHash}.${targetName}`, target],
  ]);

  return { rootJson: new TextDecoder().decode(rootRaw), files };
}

const requestPath = (input: RequestInfo | URL): string => {
  const url = typeof input === "string" ? input : input instanceof URL ? input.href : input.url;
  return new URL(url).pathname.slice(1);
};

/**
 * A fetch that serves a repository's files and records each request's path.
 * `override` runs first for every request and may throw (to simulate a network
 * failure) or return a response to serve instead of the files map.
 */
export function createRecordingFetch(
  files: Map<string, Uint8Array>,
  override?: (name: string) => Response | undefined,
): RecordingFetch {
  const requested: string[] = [];
  const fetch = async (input: RequestInfo | URL): Promise<Response> => {
    const name = requestPath(input);
    requested.push(name);
    const custom = override?.(name);
    if (custom) {
      return custom;
    }
    const data = files.get(name);
    return new Response(data ? new Uint8Array(data) : null, { status: data ? 200 : 404 });
  };
  return { fetch, requested };
}
