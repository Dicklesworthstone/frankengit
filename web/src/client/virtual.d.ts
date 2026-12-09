/** Every module in src/figures/ that draws a figure, keyed by its file name (src/build.ts writes it). */
declare module "virtual:figures" {
  export const figures: Record<string, () => Promise<{ default: (root: HTMLElement) => void | Promise<void> }>>;
}
