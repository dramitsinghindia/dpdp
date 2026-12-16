// Minimal OIDC Authorization Code + PKCE for the DPO console (no third-party library, no telemetry).
type Cfg = { issuer: string; client_id: string; scope?: string };

const b64url = (b: ArrayBuffer) => btoa(String.fromCharCode(...new Uint8Array(b))).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");

async function discovery(issuer: string) {
  const r = await fetch(`${issuer.replace(/\/$/, "")}/.well-known/openid-configuration`);
  return r.json() as Promise<{ authorization_endpoint: string; token_endpoint: string }>;
}

export async function startLogin(cfg: Cfg) {
  const verifier = b64url(crypto.getRandomValues(new Uint8Array(32)).buffer);
  const challenge = b64url(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(verifier)));
  const state = b64url(crypto.getRandomValues(new Uint8Array(16)).buffer);
  sessionStorage.setItem("dpdp.pkce", JSON.stringify({ verifier, state }));
  const d = await discovery(cfg.issuer);
  const p = new URLSearchParams({ response_type: "code", client_id: cfg.client_id, redirect_uri: `${location.origin}/ui/console/callback`,
    scope: cfg.scope || "openid profile email", state, code_challenge: challenge, code_challenge_method: "S256" });
  location.assign(`${d.authorization_endpoint}?${p}`);
}

export async function finishLogin(cfg: Cfg): Promise<string> {
  const q = new URLSearchParams(location.search);
  const saved = JSON.parse(sessionStorage.getItem("dpdp.pkce") || "{}");
  if (!q.get("code") || q.get("state") !== saved.state) throw new Error("login state mismatch");
  const d = await discovery(cfg.issuer);
  const r = await fetch(d.token_endpoint, { method: "POST", headers: { "Content-Type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({ grant_type: "authorization_code", code: q.get("code")!, client_id: cfg.client_id,
      redirect_uri: `${location.origin}/ui/console/callback`, code_verifier: saved.verifier }) });
  const t = await r.json();
  sessionStorage.removeItem("dpdp.pkce");
  if (!t.access_token) throw new Error(t.error_description || "token exchange failed");
  return t.access_token as string;
}
