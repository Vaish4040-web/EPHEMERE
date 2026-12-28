// The cookie belongs to the browser. Pin each open document to one account.
let identity;
export function bindAccount(account) {
  if (identity && identity.id !== account.id) {
    location.reload();
    throw new Error("Account changed.");
  }
  identity = account;
}

export function activeAccount() {
  if (!identity) throw new Error("Sign in first.");
  return identity;
}

export function accountHeaders() {
  return { "X-Ephemere": "1", "X-Account-Id": activeAccount().id };
}

export async function auth(action, data, id) {
  const response = await fetch("/api/auth/" + action, {
    cache: "no-store",
    method: data ? "POST" : "GET",
    headers: { "X-Ephemere": "1", ...(id && { "X-Account-Id": id }),
      ...(data && { "Content-Type": "application/json" }) },
    body: data ? JSON.stringify(data) : undefined,
  });
  if (response.status === 401 && ["me", "logout"].includes(action)) return {};
  const body = await response.json();
  if (!response.ok) throw new Error(body.error?.message || "Could not reach the gateway.");
  return body;
}

export const portal = account => account.role === "user" ? "/vault" : account.role === "admin" ? "/admin" : "/company";
