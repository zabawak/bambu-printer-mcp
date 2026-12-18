import fs from "node:fs";
/** Checks on local paths named by a tool call, which may come from a model following text it should not trust. */
/** Whether `candidate` is `root` or inside it, after resolving symlinks in the parts that exist. */
export declare function isInsideDirectory(root: string, candidate: string): boolean;
/** A camera snapshot is written only as a new .jpg/.jpeg file: it can never replace a script or a setting. */
export declare function snapshotSavePath(savePath: string): string;
export declare function saveNewSnapshot(savePath: string, jpeg: Buffer): Promise<string>;
/**
 * A source the server reads in full must be a regular file of bounded size: a device, FIFO or directory
 * would block or exhaust the process.
 */
export declare function assertRegularFile(filePath: string, label: string, maxBytes: number): fs.Stats;
/** Text from a printer, a file or the network before it is shown to a person or a model: one bounded line. */
export declare function deviceText(value: unknown, maxLength?: number): string;
