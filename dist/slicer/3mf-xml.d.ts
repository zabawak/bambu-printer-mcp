/** Encode text for a quoted XML attribute, preserving whitespace through XML parsing. */
export declare function xmlAttribute(value: string): string;
/** Studio 02.08.02.61 bbs_3mf.cpp writes object opt_serialize values without XML escaping.
 * Only repair its single-line key/value metadata form. Unexpected malformed XML fails closed. */
export declare function escapedModelSettings(xml: string): Promise<string>;
/** Normalize only a newly produced/restored slice, before caching or handing it to the client. */
export declare function normalize3mfMetadata(filePath: string): Promise<void>;
/**
 * Whether the tag-scanning patterns used on 3MF XML run in linear time on this text. They read an element as
 * "<tag ...> body </tag>", which is slow without bound when a file opens elements it never closes or starts a
 * tag inside another: no slicer writes either. Checks, in one pass, that no tag contains "<" and that each
 * named element is closed as often as it is opened, never closing first.
 */
export declare function scannableXml(text: string, tags: readonly string[]): boolean;
/** The text when its elements can be scanned safely; a file that cannot be is refused by name. */
export declare function scannedXml(text: string, name: string, tags: readonly string[]): string;
