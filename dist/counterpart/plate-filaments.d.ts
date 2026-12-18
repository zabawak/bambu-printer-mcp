import type JSZip from "jszip";
export interface PlateFilament {
    /** 1-based project filament number: slice_stl's load_filaments/filament_colours position, print_3mf's ams_mapping index + 1. */
    index: number;
    /** As the project declares it (project_settings.config filament_colour), #RRGGBB. */
    colour?: string;
    /** project_settings.config filament_type. */
    material?: string;
    /** project_settings.config filament_ids (Bambu's filament id, e.g. GFA00). */
    filament_id?: string;
    /** The first part (else object) on this plate that prints with it; absent for support, painting or tool changes only. */
    name?: string;
}
/**
 * One part on a plate, as the open 3MF standard places it, so a client draws it in its filament's colour without
 * reading slicer files: the mesh object `object_id`, in the model part `path` when that is not the root
 * 3D/3dmodel.model (production extension p:path, as the file names it), and the 1-based project filament it prints
 * with. `painted` is true when the slicer's painting (paint_color) recolours some of its facets.
 */
export interface PlatePart {
    object_id: number;
    /** The root object (a build item's objectid) this part belongs to: copies of one mesh may print in other filaments. */
    build_object_id: number;
    path?: string;
    name: string;
    filament: number;
    painted?: true;
    /** How many times the object places this mesh as a component, when more than once (a plain 3MF's wheels). */
    components?: number;
}
type Settings = Map<string, string>;
interface Part {
    id: string;
    subtype: string;
    name: string;
    settings: Settings;
}
interface ObjectEntry {
    id: string;
    name: string;
    settings: Settings;
    parts: Part[];
}
/** model_settings.config objects with their own settings and parts (parts never nest). */
export declare function readModelObjects(settings: string): ObjectEntry[];
/**
 * The filament states a painted facet string holds (0 is "the volume's own filament"). Studio's string is hex,
 * read last character first, each digit four bits low bit first, so the nibbles are the digits in reverse order.
 * Each node is one nibble: two low bits are the split-side count (children = sides + 1); a leaf's state is the high
 * two bits, or, when both are set, 3 + the next nibble + 15 for every preceding 0b1111 nibble.
 */
export declare function paintedStates(paint: string): number[];
/** How much mesh text is read for painting: one file, and all of them together. */
export interface PaintLimits {
    meshBytes: number;
    totalBytes: number;
}
export declare const PAINT_LIMITS: PaintLimits;
export interface PlateLayout {
    /** 1-based plate number. */
    number: number;
    /** model_settings.config object ids with an instance on this plate, in plate order. */
    objectIds: string[];
    /** Each copy on the plate: its object and that object's instance_id (model_settings.config <model_instance>). */
    instances?: {
        objectId: string;
        instanceId: number;
    }[];
    /** Metadata/plate_N.json filament_ids (0-based) when the file holds this plate's slice. */
    slicedFilamentIds?: number[];
    /** The file has no plate metadata: this one plate holds every build item. */
    allItems?: boolean;
}
export declare function studioSettings(zip: JSZip, model: string): Promise<{
    config: Record<string, unknown>;
    studioProject: boolean;
}>;
/**
 * The filaments each plate prints with, keyed by plate number. `settings` is model_settings.config, `model` the root
 * 3D/3dmodel.model text.
 */
export declare function plateFilaments(zip: JSZip, settings: string, model: string, plates: PlateLayout[], limits?: PaintLimits): Promise<{
    plates: Map<number, PlateFilament[]>;
    incomplete: Set<number>;
    project: PlateFilament[];
    buildItems: Map<number, number[]>;
    parts: Map<number, PlatePart[]>;
    partsTruncated: Map<number, number>;
}>;
export {};
