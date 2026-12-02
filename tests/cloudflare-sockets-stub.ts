export function connect(): never {
  throw new Error("cloudflare:sockets is not available in unit test environment");
}
