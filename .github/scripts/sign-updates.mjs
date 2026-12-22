// Signs the auto-update files of a draft release with the real update key (v1.20).
//
// Why: the build machines run thousands of other people's packages (npm, cargo) while they build. Before v1.20 they
// held the real update key while doing it, so one bad package could have stolen it and pushed a fake "update" to every
// hotel. Now the builds sign with a throwaway key made on the spot, and this job, which builds nothing and runs no
// package code but the pinned Tauri signer, swaps those signatures for real ones. Every new signature is checked
// against the public key the installed apps trust before anything is uploaded, so a wrong or missing key fails the
// release instead of breaking updates at hotels.
//
// Env: GH_TOKEN, GITHUB_REPOSITORY, RELEASE_ID, UPDATER_PUBKEY (tauri.conf.json › plugins.updater.pubkey),
//      TAURI_SIGNING_PRIVATE_KEY, TAURI_SIGNING_PRIVATE_KEY_PASSWORD, and optionally TAURI_BIN (default "tauri").
// A dry run on local files (for testing): node sign-updates.mjs --local <folder with files, .sig files and latest.json>
import { execFileSync } from "node:child_process";
import { createHash, createPublicKey, verify } from "node:crypto";
import { mkdtempSync, readFileSync, writeFileSync, readdirSync, existsSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, basename } from "node:path";

// key ids are shown the way minisign shows them ("minisign public key: 6BBA180FF0AF0380")
const keyId = (b) => Buffer.from(b).reverse().toString("hex").toUpperCase();
const env = (k) => { const v = process.env[k]; if (!v) throw new Error(`${k} is not set.`); return v; };

// ---- checking a Tauri (minisign) signature against the public key ----
const lines = (b64) => Buffer.from(b64.trim(), "base64").toString("utf8").split("\n").map(s => s.trim()).filter(Boolean);
export function publicKey(pubB64) {
  const raw = Buffer.from(lines(pubB64)[1], "base64"); // "Ed" + key id (8) + key (32)
  if (raw.length !== 42) throw new Error("UPDATER_PUBKEY isn't a minisign public key.");
  const x = raw.subarray(10).toString("base64url");
  return { id: keyId(raw.subarray(2, 10)), key: createPublicKey({ key: { kty: "OKP", crv: "Ed25519", x }, format: "jwk" }) };
}
export function checkSig(sigB64, data, pub) {
  const [, s, trusted, g] = lines(sigB64);
  const raw = Buffer.from(s, "base64"); // "ED" (hashed) or "Ed" + key id (8) + signature (64)
  const alg = raw.subarray(0, 2).toString(), id = keyId(raw.subarray(2, 10)), sig = raw.subarray(10);
  if (id !== pub.id) return `signed with key ${id}, but the apps trust key ${pub.id}`;
  const msg = alg === "ED" ? createHash("blake2b512").update(data).digest() : data;
  if (!verify(null, msg, pub.key, sig)) return "the signature doesn't match the file";
  const comment = (trusted || "").replace(/^trusted comment: /, "");
  if (!verify(null, Buffer.concat([sig, Buffer.from(comment)]), pub.key, Buffer.from(g || "", "base64"))) return "the signature's comment was changed";
  return null;
}

// ---- signing a file with the real key (the key stays in the environment, never on a command line) ----
function sign(file) {
  execFileSync(process.env.TAURI_BIN || "tauri", ["signer", "sign", file], { stdio: ["ignore", "ignore", "inherit"] });
  return readFileSync(file + ".sig", "utf8").trim();
}

// ---- the release: list, download, replace ----
function github() {
  const repo = env("GITHUB_REPOSITORY"), token = env("GH_TOKEN"), rel = env("RELEASE_ID");
  const h = { authorization: `Bearer ${token}`, "x-github-api-version": "2022-11-28" };
  const call = async (url, opt = {}) => {
    const r = await fetch(url, { ...opt, headers: { ...h, accept: "application/vnd.github+json", ...opt.headers } });
    if (!r.ok) throw new Error(`${opt.method || "GET"} ${url}: ${r.status} ${await r.text()}`);
    return r;
  };
  return {
    async list() {
      const out = [];
      for (let p = 1; ; p++) {
        const page = await (await call(`https://api.github.com/repos/${repo}/releases/${rel}/assets?per_page=100&page=${p}`)).json();
        out.push(...page); if (page.length < 100) return out;
      }
    },
    // fetch drops the Authorization header when GitHub redirects to its file storage
    async get(a) { return Buffer.from(await (await call(a.url, { headers: { accept: "application/octet-stream" } })).arrayBuffer()); },
    async replace(a, name, body) {
      if (a) await call(`https://api.github.com/repos/${repo}/releases/assets/${a.id}`, { method: "DELETE" });
      await call(`https://uploads.github.com/repos/${repo}/releases/${rel}/assets?name=${encodeURIComponent(name)}`,
        { method: "POST", body, headers: { "content-type": "application/octet-stream" } });
    },
  };
}
function local(dir) {
  const list = () => readdirSync(dir).map(name => ({ name, path: join(dir, name) }));
  return { async list() { return list(); }, async get(a) { return readFileSync(a.path); },
    async replace(_a, name, body) { writeFileSync(join(dir, name), body); } };
}

export async function run(store, pub) {
  const assets = await store.list(), byName = new Map(assets.map(a => [a.name, a]));
  const work = mkdtempSync(join(tmpdir(), "sign-")), fresh = new Map();
  const pairs = assets.filter(a => a.name.endsWith(".sig") && byName.has(a.name.slice(0, -4)));
  if (!pairs.length) throw new Error("No update files (.sig) in this release: nothing to sign.");
  for (const s of pairs) {
    const name = s.name.slice(0, -4), file = join(work, basename(name)), data = await store.get(byName.get(name));
    writeFileSync(file, data);
    const sig = sign(file), problem = checkSig(sig, data, pub);
    if (problem) throw new Error(`${name}: ${problem}. Is TAURI_SIGNING_PRIVATE_KEY the key whose public half is in tauri.conf.json?`);
    fresh.set(name, { sig, data });
    console.log(`signed ${name}`);
  }
  // latest.json carries the same signatures; every platform in it must point at a file signed above
  const lj = byName.get("latest.json");
  if (!lj) throw new Error("latest.json is missing from the release.");
  const latest = JSON.parse((await store.get(lj)).toString());
  for (const [k, p] of Object.entries(latest.platforms || {})) {
    const name = decodeURIComponent(new URL(p.url).pathname.split("/").pop()), f = fresh.get(name);
    if (!f) throw new Error(`latest.json › ${k} points at ${name}, which isn't an update file in this release.`);
    p.signature = f.sig;
    const problem = checkSig(p.signature, f.data, pub);
    if (problem) throw new Error(`latest.json › ${k}: ${problem}.`);
  }
  if (!Object.keys(latest.platforms || {}).length) throw new Error("latest.json lists no platforms.");
  // only now, with every signature checked, change the release
  for (const s of pairs) await store.replace(s, s.name, Buffer.from(fresh.get(s.name.slice(0, -4)).sig));
  await store.replace(lj, "latest.json", Buffer.from(JSON.stringify(latest, null, 2)));
  console.log(`${pairs.length} update files and latest.json (${Object.keys(latest.platforms).join(", ")}) now carry the real signature.`);
}

if (process.argv[1] && import.meta.url.endsWith(basename(process.argv[1]))) {
  const i = process.argv.indexOf("--local");
  const store = i > 0 ? local(process.argv[i + 1]) : github();
  run(store, publicKey(env("UPDATER_PUBKEY"))).catch(e => { console.error(`::error::${e.message}`); process.exit(1); });
}
