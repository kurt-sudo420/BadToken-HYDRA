/**
 * The dashboard's access key.
 *
 * `badtoken dashboard` prints an address that ends in `#access=<key>`. A fragment never reaches a server, and the
 * key is kept in this origin's localStorage, which, unlike a cookie, is separate for every port: another web
 * server on 127.0.0.1 (the chatbot being assessed, another account's tunnelled app) never receives it. Requests
 * to this dashboard's own /api routes send it as the X-HYDRA-Token header.
 */
export const ACCESS_STORAGE_KEY = "hydra-launch-token";
export const ACCESS_HEADER = "X-HYDRA-Token";

interface KeyStore { getItem(key: string): string | null; setItem(key: string, value: string): void }
interface Place { pathname: string; search: string; hash: string }

/**
 * The key in a `#access=...` fragment (null when it is empty), the fragment left without it ("" when nothing is
 * left), and whether the fragment held an `access=` part at all.
 */
export function splitAccess(hash: string): { key: string | null; rest: string; found: boolean } {
  const body = hash.startsWith("#") ? hash.slice(1) : hash;
  const parts = body.split("&");
  let key: string | null = null;
  let found = false;
  const kept: string[] = [];
  for (const part of parts) {
    if (part.startsWith("access=")) {
      found = true;
      try { key = decodeURIComponent(part.slice("access=".length)); } catch { key = part.slice("access=".length); }
    } else if (part !== "") kept.push(part);
  }
  return { key: key === "" ? null : key, rest: kept.length ? "#" + kept.join("&") : "", found };
}

/**
 * Store a key from the address and return the address to show instead, or null when it holds no `access=` part.
 * The part is taken out even when the key cannot be stored (no store, or site data blocked), so the key never
 * stays in the address bar or history and the hash router never sees it as a route; the page then stays
 * read-only, which the dashboard already explains.
 */
export function captureAccess(place: Place, store: KeyStore | null): string | null {
  const { key, rest, found } = splitAccess(place.hash);
  if (!found) return null;
  if (key !== null && store) {
    try { store.setItem(ACCESS_STORAGE_KEY, key); } catch { /* storage refused: the page stays read-only */ }
  }
  return place.pathname + place.search + rest;
}

export function storedKey(store: KeyStore | null | undefined): string {
  try { return store?.getItem(ACCESS_STORAGE_KEY) ?? ""; } catch { return ""; }
}

/** Only this page's own /api routes get the key; any other address (another origin, a static file) does not. */
export function needsKey(url: string, origin: string): boolean {
  let target: URL;
  try { target = new URL(url, origin + "/"); } catch { return false; }
  return target.origin === origin && target.pathname.startsWith("/api/");
}

function browserStore(): KeyStore | null {
  try { return typeof localStorage === "undefined" ? null : localStorage; } catch { return null; }
}

export function launchToken(): string { return storedKey(browserStore()); }

/**
 * Run once before the app renders: take the key out of the address bar, and add it to every same-origin /api
 * request, so read routes can report whether launching is enabled and mutating routes are allowed.
 */
export function installAccess(): void {
  if (typeof window === "undefined") return;
  const store = browserStore();
  // Cleaned even when localStorage is unavailable: the key must not stay in the address bar or reach the router.
  const shown = captureAccess(window.location, store);
  if (shown !== null) window.history.replaceState(window.history.state, "", shown);
  // The access address pasted into a tab that already shows the dashboard changes only the fragment, so the
  // page does not load again: take the key, clean the address before the router sees it (this listener is added
  // before the app renders, so it runs before the router's), and reload so every view asks again whether
  // launching is enabled. With no store nothing changed, so there is nothing to reload for.
  window.addEventListener("hashchange", () => {
    const later = captureAccess(window.location, store);
    if (later === null) return;
    window.history.replaceState(window.history.state, "", later);
    if (store) window.location.reload();
  });
  const original = window.fetch.bind(window);
  window.fetch = (input: RequestInfo | URL, init?: RequestInit) => {
    const key = storedKey(store);
    const url = typeof input === "string" ? input : input instanceof URL ? input.href : input.url;
    if (!key || !needsKey(url, window.location.origin)) return original(input, init);
    const headers = new Headers(init?.headers ?? (input instanceof Request ? input.headers : undefined));
    if (!headers.has(ACCESS_HEADER)) headers.set(ACCESS_HEADER, key);
    return original(input, { ...init, headers });
  };
}
