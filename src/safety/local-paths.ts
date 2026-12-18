import fs from "node:fs";
import fsp from "node:fs/promises";
import path from "node:path";

/** Checks on local paths named by a tool call, which may come from a model following text it should not trust. */

/** Whether `candidate` is `root` or inside it, after resolving symlinks in the parts that exist. */
export function isInsideDirectory(root: string, candidate: string): boolean {
  const real = (value: string): string => {
    let current = path.resolve(value);
    const tail: string[] = [];
    for (;;) {
      try { return path.join(fs.realpathSync(current), ...tail); }
      catch {
        const parent = path.dirname(current);
        if (parent === current) return path.resolve(value);
        tail.unshift(path.basename(current));
        current = parent;
      }
    }
  };
  const relative = path.relative(real(root), real(candidate));
  return relative === "" || (!relative.startsWith("..") && !path.isAbsolute(relative));
}

/** A camera snapshot is written only as a new .jpg/.jpeg file: it can never replace a script or a setting. */
export function snapshotSavePath(savePath: string): string {
  const resolved = path.resolve(savePath);
  if (savePath.includes("\0") || !/\.jpe?g$/i.test(resolved)) {
    throw new Error("save_path must name a .jpg or .jpeg file.");
  }
  return resolved;
}

export async function saveNewSnapshot(savePath: string, jpeg: Buffer): Promise<string> {
  const resolved = snapshotSavePath(savePath);
  try {
    // wx: fails on any existing entry, including a symlink, so nothing is overwritten or followed.
    await fsp.writeFile(resolved, jpeg, { flag: "wx" });
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code === "EEXIST") {
      throw new Error(`save_path already exists and is never overwritten: ${resolved}`);
    }
    throw error;
  }
  return resolved;
}

/**
 * A source the server reads in full must be a regular file of bounded size: a device, FIFO or directory
 * would block or exhaust the process.
 */
export function assertRegularFile(filePath: string, label: string, maxBytes: number): fs.Stats {
  let stats: fs.Stats;
  try { stats = fs.statSync(filePath); }
  catch { throw new Error(`${label} does not exist or is not readable: ${filePath}`); }
  if (!stats.isFile()) throw new Error(`${label} is not a regular file: ${filePath}`);
  if (stats.size > maxBytes) {
    throw new Error(`${label} is ${stats.size} bytes; the limit is ${maxBytes} bytes: ${filePath}`);
  }
  return stats;
}

/** Text from a printer, a file or the network before it is shown to a person or a model: one bounded line. */
export function deviceText(value: unknown, maxLength = 160): string {
  // eslint-disable-next-line no-control-regex
  const text = String(value ?? "").replace(/[\u0000-\u001f\u007f-\u009f\u2028\u2029]+/g, " ").trim();
  return text.length > maxLength ? `${text.slice(0, maxLength)}…` : text;
}
