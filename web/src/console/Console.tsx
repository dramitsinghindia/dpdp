import { useEffect, useState } from "react";
import { NavLink, Route, Routes, useNavigate } from "react-router-dom";
import { api, consoleToken } from "../api";
import { finishLogin, startLogin } from "../oidc";
import { Err, Field, errText, useLoad } from "../ui";
import { ApiKeys, AuditPage, Laws, Overview, Security, BreachDetail, Breaches, ConsentPage, Dashboard, Erasure, Governance, Inventory, RequestDetail, Requests, Vendors } from "./pages";

export default function Console() {
  const [token, setToken] = useState(consoleToken.get());
  if (!token) return <SignIn onToken={(t) => { consoleToken.set(t); setToken(t); }} />;
  const out = () => { consoleToken.clear(); setToken(null); };
  const links: [string, string][] = [["", "Compliance overview"], ["activity", "Activity dashboard"], ["requests", "Rights & grievances"], ["breaches", "Breaches"], ["consent", "Consent & notices"],
    ["erasure", "Retention & erasure"], ["inventory", "Data map & RoPA"], ["vendors", "Processors"], ["governance", "Governance & SDF"], ["audit", "Audit & export"], ["laws", "Laws (GDPR, CCPA…)"], ["security", "Cyber security (CERT-In)"], ["keys", "API keys"]];
  return (
    <div className="shell">
      <a className="skip" href="#main">Skip to content</a>
      <nav className="nav" aria-label="Console sections">
        <h1>DPDP Console</h1>
        {links.map(([p, l]) => <NavLink key={p} end={p === ""} to={`/console/${p}`}>{l}</NavLink>)}
        <a href="#" onClick={(e) => { e.preventDefault(); out(); }}>Sign out</a>
      </nav>
      <main className="main" id="main" tabIndex={-1}>
        <Routes>
          <Route index element={<Overview />} />
          <Route path="activity" element={<Dashboard />} />
          <Route path="requests" element={<Requests />} />
          <Route path="requests/:id" element={<RequestDetail />} />
          <Route path="breaches" element={<Breaches />} />
          <Route path="breaches/:id" element={<BreachDetail />} />
          <Route path="consent" element={<ConsentPage />} />
          <Route path="erasure" element={<Erasure />} />
          <Route path="inventory" element={<Inventory />} />
          <Route path="vendors" element={<Vendors />} />
          <Route path="governance" element={<Governance />} />
          <Route path="audit" element={<AuditPage />} />
          <Route path="keys" element={<ApiKeys />} />
          <Route path="laws" element={<Laws />} />
          <Route path="security" element={<Security />} />
        </Routes>
      </main>
    </div>
  );
}

function SignIn({ onToken }: { onToken: (t: string) => void }) {
  const cfg = useLoad(() => api.get("/v1/public/ui-config", null), []);
  const [key, setKey] = useState("");
  const [err, setErr] = useState<string | null>(null);
  return (
    <div className="portal">
      <div className="card">
        <h2>Sign in to the DPDP console</h2>
        <Err msg={err} />
        {cfg.data?.oidc && <p><button onClick={() => startLogin(cfg.data.oidc).catch((e) => setErr(errText(e)))}>Sign in with SSO</button>
          <span className="muted"> Multi-factor authentication is required.</span></p>}
        {cfg.data?.api_key_login !== false && <form onSubmit={async (e) => { e.preventDefault(); try { await api.get("/v1/dashboard", key); onToken(key); } catch (x) { setErr(errText(x)); } }}>
          <Field label="Or use an API key (break-glass / initial setup)"><input type="password" value={key} onChange={(e) => setKey(e.target.value)} /></Field>
          <button className="secondary">Use key</button>
        </form>}
      </div>
    </div>
  );
}

export function Callback() {
  const nav = useNavigate();
  const [err, setErr] = useState<string | null>(null);
  useEffect(() => {
    api.get("/v1/public/ui-config", null).then((c) => finishLogin(c.oidc)).then((t) => { consoleToken.set(t); nav("/console"); })
      .catch((e) => setErr(errText(e)));
  }, [nav]);
  return <div className="portal"><Err msg={err} />{!err && "Signing in…"}</div>;
}
