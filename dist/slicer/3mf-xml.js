/** XML output boundary for 3MF metadata; no printer calls or geometry/G-code changes. */
import fs from "node:fs/promises";
import { randomUUID } from "node:crypto";
import { SaxesParser } from "saxes";
import { readSafe3mfArchive } from "../safety/archive.js";
/** Encode text for a quoted XML attribute, preserving whitespace through XML parsing. */
export function xmlAttribute(value) {
    const entities = { "&": "&amp;", '"': "&quot;", "'": "&apos;", "<": "&lt;", ">": "&gt;", "\t": "&#9;", "\n": "&#10;", "\r": "&#13;" };
    return value.replace(/[\u0000-\u0008\u000b\u000c\u000e-\u001f]/g, "").replace(/[&"'<>\t\r\n]/g, char => entities[char]);
}
const parses = (xml) => {
    try {
        let root;
        const parser = new SaxesParser();
        parser.on("error", error => { throw error; });
        parser.on("opentag", node => { root ?? (root = node.name); });
        parser.write(xml).close();
        return root === "config";
    }
    catch {
        return false;
    }
};
/** Studio 02.08.02.61 bbs_3mf.cpp writes object opt_serialize values without XML escaping.
 * Only repair its single-line key/value metadata form. Unexpected malformed XML fails closed. */
export async function escapedModelSettings(xml) {
    if (Buffer.byteLength(xml) > 16 * 1024 * 1024)
        throw Error("3MF model settings exceed the 16 MiB XML limit.");
    if (await parses(xml))
        return xml;
    const lines = xml.split(/(?<=\n)/);
    for (let i = 0; i < lines.length; i++) {
        const match = /^([ \t]*<metadata\s+key="[\w.:-]+"\s+value=")(.*)("\s*\/>[ \t]*\r?\n?)$/.exec(lines[i]);
        if (!match || await parses('<config>' + lines[i] + '</config>'))
            continue;
        lines[i] = match[1] + xmlAttribute(match[2]) + match[3];
    }
    const repaired = lines.join('');
    if (!await parses(repaired))
        throw Error("Slicer produced malformed Metadata/model_settings.config; no safe attribute repair is available.");
    return repaired;
}
/** Normalize only a newly produced/restored slice, before caching or handing it to the client. */
export async function normalize3mfMetadata(filePath) {
    const { zip } = await readSafe3mfArchive(filePath);
    const entry = zip.file('Metadata/model_settings.config');
    if (!entry)
        return;
    const original = await entry.async('string'), repaired = await escapedModelSettings(original);
    if (repaired === original)
        return;
    zip.file(entry.name, repaired);
    const staged = filePath + '.' + randomUUID() + '.xml-tmp';
    try {
        await fs.writeFile(staged, await zip.generateAsync({ type: 'nodebuffer', compression: 'DEFLATE' }), { flag: 'wx', mode: 0o600 });
        await fs.rename(staged, filePath);
    }
    finally {
        await fs.rm(staged, { force: true }).catch(() => { });
    }
}
/**
 * Whether the tag-scanning patterns used on 3MF XML run in linear time on this text. They read an element as
 * "<tag ...> body </tag>", which is slow without bound when a file opens elements it never closes or starts a
 * tag inside another: no slicer writes either. Checks, in one pass, that no tag contains "<" and that each
 * named element is closed as often as it is opened, never closing first.
 */
export function scannableXml(text, tags) {
    const depth = new Map(tags.map(tag => [tag, 0]));
    let at = 0;
    for (;;) {
        const open = text.indexOf("<", at);
        if (open < 0)
            break;
        if (text.startsWith("<!--", open)) {
            const end = text.indexOf("-->", open + 4);
            if (end < 0)
                return false;
            at = end + 3;
            continue;
        }
        if (text.startsWith("<![CDATA[", open)) {
            const end = text.indexOf("]]>", open + 9);
            if (end < 0)
                return false;
            at = end + 3;
            continue;
        }
        const close = text.indexOf(">", open + 1);
        if (close < 0)
            return false;
        const inner = text.indexOf("<", open + 1);
        if (inner >= 0 && inner < close)
            return false;
        at = close + 1;
        if (depth.size === 0)
            continue;
        const closing = text.charCodeAt(open + 1) === 47;
        const nameStart = open + (closing ? 2 : 1);
        let nameEnd = nameStart;
        for (; nameEnd < close && nameEnd - nameStart < 80; nameEnd++) {
            const code = text.charCodeAt(nameEnd);
            // Stops at whitespace, "/" and ">": the end of an element name.
            if (code <= 32 || code === 47 || code === 62)
                break;
        }
        const qualified = text.slice(nameStart, nameEnd);
        const name = qualified.slice(qualified.lastIndexOf(":") + 1);
        const current = depth.get(name);
        if (current === undefined)
            continue;
        if (closing) {
            if (current === 0)
                return false;
            depth.set(name, current - 1);
        }
        else if (text.charCodeAt(close - 1) !== 47)
            depth.set(name, current + 1);
    }
    return [...depth.values()].every(count => count === 0);
}
/** The text when its elements can be scanned safely; a file that cannot be is refused by name. */
export function scannedXml(text, name, tags) {
    if (text && !scannableXml(text, tags))
        throw new Error(`${name} is not well-formed XML and cannot be read.`);
    return text;
}
