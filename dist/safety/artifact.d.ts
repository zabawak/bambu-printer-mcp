export declare function cancelPendingPrinterOperations(_host: string, serial: string): void;
export declare function withPrinterOperation<T>(_host: string, serial: string, operation: (assertActive: () => void) => Promise<T>): Promise<T>;
export declare function withPrintSnapshot<T>(source: string, operation: (snapshot: string, retainForDispatchedUpload: () => void) => Promise<T>, root?: string): Promise<T>;
export declare function uniquePrintName(filename: string): string;
export declare function normalizedRemotePath(filename: string): string;
