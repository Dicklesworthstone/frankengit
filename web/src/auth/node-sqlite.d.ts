// Minimal ambient types for Node 24's built-in node:sqlite used by broker.test.ts
// under `node --test`; `@types/bun` does not declare this built-in module.
declare module "node:sqlite" {
  export interface StatementSync {
    all(...params: unknown[]): Array<Record<string, unknown>>;
    get(...params: unknown[]): Record<string, unknown> | undefined;
    run(...params: unknown[]): { changes: number | bigint; lastInsertRowid?: number | bigint };
  }
  export class DatabaseSync {
    constructor(location: string);
    exec(sql: string): void;
    prepare(sql: string): StatementSync;
    close(): void;
  }
}
