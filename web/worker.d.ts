// Types for worker.js, which src/serve.ts runs locally.
interface ForgeEnv {
  ASSETS: { fetch(request: Request): Promise<Response> };
  FORGE_ORIGIN: string;
  FORGE_ROUTE: string;
  FORGE_TOKEN: string;
}
declare const worker: { fetch(request: Request, env: ForgeEnv): Promise<Response> };
export default worker;
