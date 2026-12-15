import {
  repositoryBinding,
  requirePublicRepository,
  type RepositoryBinding,
  type VisibilityOptions,
  type VisibilityPermitStage,
} from "../visibility";
import { Store, type StoreTarget } from "./store";

/** Resolve an operator-supplied source, never a generated page's own metadata. */
export function generationRepository(forge: string, repositoryId?: string): RepositoryBinding {
  const url = new URL(forge);
  const route = url.pathname;
  const configuredRoute = forge.match(/^[a-z][a-z0-9+.-]*:\/\/[^/?#]+(\/[^?#]*)$/i)?.[1];
  const binding = repositoryBinding({
    origin: url.origin,
    route,
    repositoryId: repositoryId ?? route.match(/\/([0-9a-f]{32})\.git$/)?.[1],
  });
  if (!binding || configuredRoute !== route || url.username || url.password || url.search || url.hash) throw new Error("Invalid generation source: configure an exact forge route and repositoryId.");
  return binding;
}

/** No state directory, output file, or KV upload is created until fg admits this repository. */
export async function publicPageStore(
  binding: RepositoryBinding,
  token: string | (() => string),
  stateDir: string,
  target: StoreTarget,
  version: number,
  options: VisibilityOptions = {},
): Promise<Store> {
  const resolveToken = typeof token === "function" ? token : () => token;
  const permit = (stage: VisibilityPermitStage = "permit_check") =>
    requirePublicRepository(binding, resolveToken(), { ...options, stage });
  await permit("preflight");
  return new Store(stateDir, target, version, permit);
}
