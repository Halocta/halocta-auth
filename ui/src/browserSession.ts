// The server authenticates the HttpOnly cookie. The random marker only
// synchronizes tabs and separates in-memory drafts across sign-ins.
export const sessionKey = "halocta.session";
export const consoleHeaders = { "X-Halocta-Request": "console" };

export function signedIn(username: string) {
  localStorage.setItem("admin", username);
  localStorage.setItem(sessionKey, crypto.randomUUID());
}

export function signedOut() {
  localStorage.removeItem(sessionKey);
  localStorage.removeItem("admin");
  localStorage.removeItem("role");
}

export function consoleFetch(path: string, options: RequestInit = {}) {
  const headers = new Headers(options.headers);
  headers.set("X-Halocta-Request", "console");
  return fetch(path, { ...options, headers, mode: "same-origin", credentials: "same-origin", cache: "no-store" });
}
