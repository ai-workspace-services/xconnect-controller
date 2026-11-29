import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const PLACEHOLDER = "REPLACE_WITH_HYPERDRIVE_ID";
const KV_PLACEHOLDER = "REPLACE_WITH_KV_NAMESPACE_ID";

/**
 * Render wrangler configuration for deployment.
 * Injects a valid Hyperdrive ID and optional KV namespace ID if present;
 * otherwise removes the placeholder blocks so `wrangler deploy` can still deploy.
 */
export function renderWranglerConfig(rawToml, hyperdriveId = "", cacheKvId = "") {
  let toml = rawToml;
  let hyperdriveConfigured = false;
  let kvConfigured = false;

  const trimmedId = (hyperdriveId ?? "").trim();
  if (trimmedId && trimmedId !== PLACEHOLDER) {
    if (trimmedId.includes('"') || trimmedId.includes("\n")) {
      throw new Error("invalid CLOUDFLARE_HYPERDRIVE_ID");
    }
    toml = toml.replace(`id = "${PLACEHOLDER}"`, `id = "${trimmedId}"`);
    hyperdriveConfigured = true;
  } else {
    toml = toml.replace(
      /\[\[hyperdrive\]\][\s\S]*?(?=\n\[\[kv_namespaces\]\]|\n\[vars\]|\n\[|$)/,
      "",
    );
  }

  const trimmedKvId = (cacheKvId ?? "").trim();
  if (trimmedKvId && trimmedKvId !== KV_PLACEHOLDER) {
    if (trimmedKvId.includes('"') || trimmedKvId.includes("\n")) {
      throw new Error("invalid CLOUDFLARE_CACHE_KV_ID");
    }
    toml = toml.replace(`id = "${KV_PLACEHOLDER}"`, `id = "${trimmedKvId}"`);
    kvConfigured = true;
  } else {
    toml = toml.replace(
      /\[\[kv_namespaces\]\][\s\S]*?(?=\n\[vars\]|\n\[|$)/,
      "",
    );
  }

  return {
    toml: toml.replace(/\n{3,}/g, "\n\n"),
    hyperdriveConfigured,
    kvConfigured,
  };
}

function main() {
  const cwd = process.cwd();
  const inputPath = path.resolve(cwd, process.argv[2] || "wrangler.toml");
  const outputPath = path.resolve(cwd, process.argv[3] || "wrangler.deploy.toml");
  const rawToml = fs.readFileSync(inputPath, "utf8");
  const { toml, hyperdriveConfigured, kvConfigured } = renderWranglerConfig(
    rawToml,
    process.env.CLOUDFLARE_HYPERDRIVE_ID || "",
    process.env.CLOUDFLARE_CACHE_KV_ID || "",
  );
  fs.writeFileSync(outputPath, toml, "utf8");
  if (!hyperdriveConfigured) {
    console.log(
      "Notice: CLOUDFLARE_HYPERDRIVE_ID not set; deploying without [[hyperdrive]] binding (/healthz and SSE fallback active).",
    );
  } else {
    console.log("Rendered wrangler.deploy.toml with configured Hyperdrive binding.");
  }
  if (kvConfigured) {
    console.log("Rendered wrangler.deploy.toml with configured XCONNECT_CACHE_KV binding.");
  }
}

const isEntrypoint =
  process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url);
if (isEntrypoint) {
  main();
}
