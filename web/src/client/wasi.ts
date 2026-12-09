/**
 * Just enough WASI preview1 to run FrankenGit's own Rust, compiled to one command, in a page:
 * arguments, stdin, stdout and stderr, and one read-only directory of files held in memory,
 * preopened at /data. Nothing reaches the network or the disk.
 * (Shared with frankenaccounting.com, which runs its engines the same way.)
 */

const ESUCCESS = 0;
const EBADF = 8;
const EINVAL = 28;
const ENOENT = 44;
const ENOSYS = 52;

class Exit {
  constructor(readonly code: number) {}
}

export interface Run {
  code: number;
  stdout: Uint8Array;
  stderr: string;
  ms: number;
}

interface Open {
  data: Uint8Array;
  at: number;
  dir?: boolean;
}

const utf8 = new TextEncoder();

/** Runs a WASI command module once, start to exit. */
export async function run(
  module: WebAssembly.Module,
  o: { args?: string[]; stdin?: Uint8Array | string; files?: Map<string, Uint8Array> },
): Promise<Run> {
  const args = ["prog", ...(o.args ?? [])].map((a) => utf8.encode(a + "\0"));
  const stdin = typeof o.stdin === "string" ? utf8.encode(o.stdin) : (o.stdin ?? new Uint8Array());
  const files = o.files ?? new Map<string, Uint8Array>();
  const out: Uint8Array[] = [];
  const err: Uint8Array[] = [];
  const fds = new Map<number, Open>([
    [0, { data: stdin, at: 0 }],
    [3, { data: new Uint8Array(), at: 0, dir: true }],
  ]);
  let next = 4;
  let memory: WebAssembly.Memory;
  const view = () => new DataView(memory.buffer);
  const bytes = () => new Uint8Array(memory.buffer);
  const text = (ptr: number, len: number) => new TextDecoder().decode(bytes().subarray(ptr, ptr + len));

  const writeList = (list: Uint8Array[], countPtr: number, bufPtr: number, sizesPtr?: number) => {
    let at = bufPtr;
    list.forEach((item, i) => {
      view().setUint32(countPtr + i * 4, at, true);
      bytes().set(item, at);
      at += item.length;
    });
    if (sizesPtr !== undefined) view().setUint32(sizesPtr, at - bufPtr, true);
    return ESUCCESS;
  };

  const wasi: Record<string, (...a: any[]) => number> = {
    args_sizes_get(countPtr: number, sizePtr: number) {
      view().setUint32(countPtr, args.length, true);
      view().setUint32(sizePtr, args.reduce((n, a) => n + a.length, 0), true);
      return ESUCCESS;
    },
    args_get(argvPtr: number, bufPtr: number) {
      return writeList(args, argvPtr, bufPtr);
    },
    environ_sizes_get(countPtr: number, sizePtr: number) {
      view().setUint32(countPtr, 0, true);
      view().setUint32(sizePtr, 0, true);
      return ESUCCESS;
    },
    environ_get() {
      return ESUCCESS;
    },
    fd_write(fd: number, iovs: number, iovsLen: number, writtenPtr: number) {
      let written = 0;
      for (let i = 0; i < iovsLen; i++) {
        const ptr = view().getUint32(iovs + i * 8, true);
        const len = view().getUint32(iovs + i * 8 + 4, true);
        const chunk = bytes().slice(ptr, ptr + len);
        if (fd === 1) out.push(chunk);
        else if (fd === 2) err.push(chunk);
        else return EBADF;
        written += len;
      }
      view().setUint32(writtenPtr, written, true);
      return ESUCCESS;
    },
    fd_read(fd: number, iovs: number, iovsLen: number, readPtr: number) {
      const f = fds.get(fd);
      if (!f || f.dir) return EBADF;
      let read = 0;
      for (let i = 0; i < iovsLen; i++) {
        const ptr = view().getUint32(iovs + i * 8, true);
        const len = view().getUint32(iovs + i * 8 + 4, true);
        const chunk = f.data.subarray(f.at, f.at + len);
        bytes().set(chunk, ptr);
        f.at += chunk.length;
        read += chunk.length;
        if (chunk.length < len) break;
      }
      view().setUint32(readPtr, read, true);
      return ESUCCESS;
    },
    fd_close(fd: number) {
      fds.delete(fd);
      return ESUCCESS;
    },
    fd_fdstat_get(fd: number, ptr: number) {
      const f = fds.get(fd);
      if (!f && fd > 2) return EBADF;
      const v = view();
      v.setUint8(ptr, fd <= 2 ? 2 : f?.dir ? 3 : 4);
      v.setUint16(ptr + 2, 0, true);
      v.setBigUint64(ptr + 8, 0xffffffffn, true);
      v.setBigUint64(ptr + 16, 0xffffffffn, true);
      return ESUCCESS;
    },
    fd_filestat_get(fd: number, ptr: number) {
      const f = fds.get(fd);
      if (!f) return EBADF;
      const v = view();
      for (let i = 0; i < 64; i += 8) v.setBigUint64(ptr + i, 0n, true);
      v.setUint8(ptr + 16, f.dir ? 3 : 4);
      v.setBigUint64(ptr + 24, 1n, true);
      v.setBigUint64(ptr + 32, BigInt(f.data.length), true);
      return ESUCCESS;
    },
    fd_prestat_get(fd: number, ptr: number) {
      if (fd !== 3) return EBADF;
      view().setUint8(ptr, 0);
      view().setUint32(ptr + 4, "/data".length, true);
      return ESUCCESS;
    },
    fd_prestat_dir_name(fd: number, ptr: number, len: number) {
      if (fd !== 3) return EBADF;
      bytes().set(utf8.encode("/data").subarray(0, len), ptr);
      return ESUCCESS;
    },
    path_open(dirfd: number, _dirflags: number, pathPtr: number, pathLen: number, oflags: number, ...rest: any[]) {
      if (dirfd !== 3) return EBADF;
      const fdOut = rest[rest.length - 1] as number;
      const name = text(pathPtr, pathLen).replace(/^\.?\/+/, "");
      // Writing, creating or truncating (oflags 1, 4, 8) is refused: the directory is read-only.
      if (oflags & 0xd) return EINVAL;
      const data = files.get(name);
      if (!data && !(oflags & 0x2)) return ENOENT;
      fds.set(next, data ? { data, at: 0 } : { data: new Uint8Array(), at: 0, dir: true });
      view().setUint32(fdOut, next++, true);
      return ESUCCESS;
    },
    proc_exit(code: number) {
      throw new Exit(code);
    },
    random_get(ptr: number, len: number) {
      crypto.getRandomValues(bytes().subarray(ptr, ptr + len));
      return ESUCCESS;
    },
    clock_time_get(_id: number, _precision: bigint, ptr: number) {
      view().setBigUint64(ptr, BigInt(Math.round((performance.timeOrigin + performance.now()) * 1e6)), true);
      return ESUCCESS;
    },
    sched_yield() {
      return ESUCCESS;
    },
  };
  const imports = {
    wasi_snapshot_preview1: new Proxy(wasi, {
      get: (target, name: string) => target[name] ?? (() => ENOSYS),
    }),
  };
  const instance = await WebAssembly.instantiate(module, imports);
  memory = instance.exports.memory as WebAssembly.Memory;
  const t0 = performance.now();
  let code = 0;
  try {
    (instance.exports._start as () => void)();
  } catch (e) {
    if (e instanceof Exit) code = e.code;
    // A Rust panic aborts the module (panic = "abort") with a trap, after printing its message to
    // stderr; keep that message rather than losing it with the exception.
    else if (e instanceof WebAssembly.RuntimeError) {
      code = 134;
      err.push(utf8.encode(`${err.length ? "\n" : ""}trap: ${e.message}`));
    } else throw e;
  }
  const ms = performance.now() - t0;
  const join = (parts: Uint8Array[]) => {
    const all = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
    let at = 0;
    for (const p of parts) {
      all.set(p, at);
      at += p.length;
    }
    return all;
  };
  return { code, stdout: join(out), stderr: new TextDecoder().decode(join(err)), ms };
}
