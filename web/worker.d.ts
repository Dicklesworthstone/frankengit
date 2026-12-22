// Types for worker.js, which src/serve.ts runs locally.
import type { RepositoryEnvironment } from "./src/visibility";
import type { ViewerEnv } from "./src/viewer/route";
import type { HostedAuthEnvironment } from "./src/auth/config";
export { HostedSignInBroker } from "./src/auth/broker";
interface ForgeEnv extends RepositoryEnvironment, ViewerEnv, HostedAuthEnvironment {
  ASSETS: { fetch(request: Request): Promise<Response> };
}
declare const worker: { fetch(request: Request, env: ForgeEnv): Promise<Response> };
export default worker;
