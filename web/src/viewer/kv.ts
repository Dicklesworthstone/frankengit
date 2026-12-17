// Wrangler's bulk CLI discards the per-key result. Keep its authentication, but
// check the actual bulk response before a manifest or frame can select the batch.
import { join } from "node:path";

const MAX_RECEIPT_BYTES = 64 * 1024;

export async function completeKvReceipt(response: Response, count: number): Promise<boolean> {
  if (response.status !== 200 || !response.body) {
    await response.body?.cancel().catch(() => {});
    return false;
  }
  const reader = response.body.getReader();
  try {
    const decoder = new TextDecoder("utf-8", { fatal: true });
    let bytes = 0;
    let text = "";
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      bytes += value.byteLength;
      if (bytes > MAX_RECEIPT_BYTES) return false;
      text += decoder.decode(value, { stream: true });
    }
    const { success, errors, result } = JSON.parse(text + decoder.decode());
    const empty = (list: unknown) => list === undefined || (Array.isArray(list) && list.length === 0);
    return success === true && empty(errors) && result?.successful_key_count === count &&
      empty(result.unsuccessful_keys);
  } catch {
    return false;
  } finally {
    await reader.cancel().catch(() => {});
    reader.releaseLock();
  }
}

// Never include auth output, response bodies or failed key names in diagnostics.
async function wrangler(cwd: string, env: NodeJS.ProcessEnv, ...args: string[]) {
  const cli = join(cwd, "node_modules", ".bin", "wrangler");
  const p = Bun.spawn([cli, ...args, "--json"], {
    cwd, env, stdin: "ignore", stdout: "pipe", stderr: "pipe", timeout: 30_000,
  });
  const [out, code] = await Promise.all([new Response(p.stdout).text(), p.exited, new Response(p.stderr).text()]);
  if (code === 0) {
    try { return JSON.parse(out); } catch { /* do not expose a token in the parse error */ }
  }
  throw new Error(`Unable to read Wrangler ${args.join(" ")} (exit ${code})`);
}

async function accountId(cwd: string, env: NodeJS.ProcessEnv): Promise<string> {
  const configured = env.CLOUDFLARE_ACCOUNT_ID ?? env.CF_ACCOUNT_ID;
  if (configured) return configured;
  const identity = await wrangler(cwd, env, "whoami");
  if (identity?.loggedIn !== true || !Array.isArray(identity.accounts) || identity.accounts.length !== 1) {
    throw new Error("Set CLOUDFLARE_ACCOUNT_ID to select one KV account");
  }
  return identity.accounts[0]?.id;
}

export async function kvUpload(cwd: string, namespaceId: string) {
  // Bun.spawn can otherwise inherit the launch environment even after a token
  // rotation. Validate and use one environment for both Wrangler invocations.
  const env = { ...process.env };
  // Only the public production endpoint is configured for this publisher. Never
  // forward a saved Wrangler credential to an overridden host or a redirect.
  const base = "https://api.cloudflare.com/client/v4";
  if ((env.CLOUDFLARE_API_BASE_URL ?? env.CF_API_BASE_URL ?? base) !== base ||
      (env.CLOUDFLARE_COMPLIANCE_REGION ?? "public") !== "public" ||
      (env.WRANGLER_API_ENVIRONMENT ?? "production") !== "production") {
    throw new Error("Unsupported KV API endpoint or region");
  }
  const account = await accountId(cwd, env);
  if (typeof account !== "string" || !/^[a-f0-9]{32}$/i.test(account) || !/^[a-f0-9]{32}$/i.test(namespaceId)) {
    throw new Error("Invalid Cloudflare account or KV namespace ID");
  }
  const url = `${base}/accounts/${account}/storage/kv/namespaces/${namespaceId}/bulk`;
  const auth = await wrangler(cwd, env, "auth", "token");
  const headers: Record<string, string> = {
    "content-type": "application/json",
    "user-agent": "frankengit-agent (+https://github.com/Dicklesworthstone/frankengit)",
  };
  if ((auth?.type === "api_token" || auth?.type === "oauth") && typeof auth.token === "string" && auth.token) {
    headers.authorization = "Bearer " + auth.token;
  } else if (auth?.type === "api_key" && typeof auth.key === "string" && auth.key && typeof auth.email === "string" && auth.email) {
    headers["x-auth-key"] = auth.key;
    headers["x-auth-email"] = auth.email;
  } else {
    throw new Error("Missing Wrangler credentials for KV");
  }
  return async (body: string, count: number) => {
    try {
      const response = await fetch(url, {
        method: "PUT", headers, body, redirect: "error", signal: AbortSignal.timeout(120_000),
      });
      if (await completeKvReceipt(response, count)) return;
      return `incomplete KV bulk acknowledgement (HTTP ${response.status})`;
    } catch {
      return "KV bulk request failed";
    }
  };
}
