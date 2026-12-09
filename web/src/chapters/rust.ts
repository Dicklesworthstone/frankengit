import { code } from "../data";
import { blob, escape, repo } from "../layout";
import { chapterClose, chapterOpen, figure, grouped, panel, section, type Chapter } from "../parts";

export const rust: Chapter = {
  id: "rust",
  number: "06",
  label: "Nothing underneath",
  short: "Rust",
  icon: "lock",
  colour: "#f472b6",
  title: "No C library *underneath*.",
  thesis:
    "Every first-party crate root forbids unsafe code. Asupersync is the only async runtime. Each crate in the dependency graph must match an approved row in the dependency registry, and production code never runs `git` or any other version-control program. When something isn’t supported, FrankenGit refuses by name instead of handing the work to a C library.",
  sections: [
    ["lockfile", "What isn’t in Cargo.lock"],
    ["owned", "Written here, and borrowed"],
  ],
  blurb: "FrankenGit is pure safe Rust in every first-party crate, with no C Git, libgit2, zlib, OpenSSL or Tokio in its dependency graph.",
};

const owned: [what: string, crate: string, detail: string][] = [
  ["Git object IDs", "fgit-crypto", "SHA-1 and SHA-256 cores to FIPS 180-4, with a SHA-1 collision-defense hook that fails closed"],
  ["DEFLATE", "fgit-deflate", "Bounded, streaming RFC 1950/1951 inflate and deflate with cancellation probes"],
  ["Packs and deltas", "fgit-pack", "Pack reading and writing, delta search and reconstruction under explicit work budgets"],
  ["Wire protocol", "fgit-wire", "Pkt-line, sideband, upload-pack and receive-pack framing, HTTP request heads"],
  ["Servers", "fgit-node", "The git://, smart HTTP and SSH services, and the browser interface on the live forge"],
  ["SSH", "fgit-ssh", "The SSH transport, including a clean-room RFC 7748 X25519"],
  ["Authority store", "fgit-authority-fsqlite", "The conditional head on FrankenSQLite, a pure-Rust SQLite"],
  ["Command line", "fgit-cli", "The `fg` binary, with its own argument parsing"],
];
const borrowed: [what: string, from: string][] = [
  ["Async runtime, RaptorQ, transport", "Asupersync, a sibling project"],
  ["Embedded database", "FrankenSQLite, a sibling project"],
  ["Signatures", "ed25519-dalek, registry row DEP-051"],
  ["Encryption", "chacha20poly1305, registry row DEP-031"],
];

/** What each usual crate would otherwise be doing in a Rust Git server. */
const ROLES: Record<string, string> = {
  tokio: "async runtime",
  hyper: "HTTP",
  openssl: "TLS, in C",
  "openssl-sys": "TLS, in C",
  rustls: "TLS",
  ring: "crypto, partly C",
  "libgit2-sys": "Git, in C",
  git2: "Git, in C",
  gix: "Git",
  flate2: "zlib",
  "libz-sys": "zlib, in C",
  miniz_oxide: "DEFLATE",
  ssh2: "SSH, in C",
  russh: "SSH",
  reqwest: "HTTP client",
  axum: "web framework",
  clap: "CLI parsing",
};
const role = (name: string) => {
  const r = ROLES[name];
  if (!r) throw Error(`rust: no role written for ${name}`);
  return r;
};

export const renderRust = () =>
  chapterOpen(rust) +
  section({
    id: "lockfile",
    eyebrow: "Dependency constitution",
    title: "What *isn’t* in Cargo.lock.",
    kicker: `A Rust Git server would usually pull in some of these. The build checked FrankenGit’s \`Cargo.lock\`, ${grouped(code.lockPackages)} packages, for each one. Every package that is there matches one of the ${code.registryRows} rows in the dependency registry, which records its licence, its unsafe code, its build scripts and how it could be removed.`,
    more: ["The dependency registry", blob("registries/dependency_policy.tsv")],
    body:
      figure({
        name: "lockfile",
        todo: "Each tile is a crate looked up in the lockfile when this page was built. Struck out means it isn’t there.",
        kind: "registry",
        source: ["cargo"],
        note: `One native exception is recorded rather than hidden: FrankenSQLite reaches \`stacker\` and \`psm\`, whose build script assembles a small stack-pointer probe. Owner decision OD-4 admits that one carve-out and \`NEG-046\` documents it. The toolchain is pinned to \`${code.nightly}\`.`,
        body: `<ul class="absent">${code.absent.map((n) => `<li><code>${n}</code><span>${role(n)}</span></li>`).join("")}${code.present
          .map((n) => `<li class="present"><code>${n}</code><span>present: ${role(n)}</span></li>`)
          .join("")}</ul><div class="forbid"><p><b>${code.rootsForbidding}<small>/${code.roots}</small></b> crate roots begin with <code>#![forbid(unsafe_code)]</code></p><p><b>${code.crates}</b> first-party crates</p><p><b>${grouped(code.lines)}</b> lines of Rust in their <code>src/</code></p></div>`,
      }),
  }) +
  section({
    id: "owned",
    eyebrow: "First party",
    title: "Written here, *and borrowed*.",
    kicker:
      "The parts that decide what Git sees are first-party: object hashing, compression, packs, the wire protocol and the servers. Well-reviewed Rust crates handle signatures and encryption, and two sibling projects supply the runtime and the database.",
    layout: "split",
    body: panel(
      `<ul class="owned">${owned
        .map(([what, crate, detail]) => `<li><b>${what}</b><a class="txt" href="${repo}/tree/main/crates/${crate}"><code>${crate}</code></a><span>${escape(detail).replace(/`(.+?)`/g, "<code>$1</code>")}</span></li>`)
        .join("")}</ul><p class="micro borrowed-h">Borrowed</p><ul class="borrowed">${borrowed.map(([what, from]) => `<li><b>${what}</b><span>${from}</span></li>`).join("")}</ul>`,
      "owned-panel",
    ),
  }) +
  chapterClose;
