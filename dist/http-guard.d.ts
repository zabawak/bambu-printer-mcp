/** The host part of a Host header or bind address, lower-cased, without port or IPv6 brackets. */
export declare function hostName(value: string | undefined): string | undefined;
export declare function isLoopbackName(name: string | undefined): boolean;
/**
 * A page that rebinds its own DNS name to this server still sends that name as Host. Only loopback names,
 * the configured bind address and explicitly allowed names pass.
 */
export declare function hostAllowed(hostHeader: string | undefined, bindHost: string, allowedHosts: ReadonlySet<string>): boolean;
/**
 * Requests without an Origin are not from a browser page. A present Origin must match the allowlist; an
 * allowlist entry without a port matches that origin on any port. With no allowlist only loopback pages pass.
 */
export declare function originAllowed(originHeader: string | undefined, allowedOrigins: ReadonlySet<string>): boolean;
/** Constant-time comparison of an Authorization header against the configured bearer token. */
export declare function bearerAllowed(authorization: string | undefined, token: string | undefined): boolean;
/** The request path without building a URL from the (attacker-chosen) Host header. */
export declare function requestPath(rawUrl: string | undefined): string | undefined;
