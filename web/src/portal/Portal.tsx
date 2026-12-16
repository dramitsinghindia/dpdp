import { useState } from "react";
import { useParams } from "react-router-dom";
import { api } from "../api";
import { Badge, Err, Field, fmtDate, useAction, useLoad } from "../ui";

const SKEY = "dpdp.portal.session";

export default function Portal() {
  const { slug = "" } = useParams();
  const [session, setSession] = useState<string | null>(sessionStorage.getItem(SKEY));
  const signOut = () => { sessionStorage.removeItem(SKEY); setSession(null); };
  return (
    <div className="portal">
      {session ? <Dashboard slug={slug} token={session} onExpired={signOut} />
               : <Login slug={slug} onSession={(t) => { sessionStorage.setItem(SKEY, t); setSession(t); }} />}
    </div>
  );
}

function Login({ slug, onSession }: { slug: string; onSession: (t: string) => void }) {
  const [identifier, setIdentifier] = useState("");
  const [challenge, setChallenge] = useState<string | null>(null);
  const [code, setCode] = useState("");
  const a = useAction();
  const contact = useLoad(() => api.get(`/v1/public/${slug}/contact`, null), [slug]);
  return (
    <div className="card">
      <h2>{contact.data?.data_fiduciary ?? "Privacy portal"}</h2>
      <p className="muted">See and change how your personal data is used, make a request, or raise a grievance.</p>
      <Err msg={a.error} />
      {!challenge ? (
        <form onSubmit={async (e) => { e.preventDefault(); const r = await a.run(() => api.post(`/v1/portal/${slug}/login/start`, { identifier }, null)); if (r) setChallenge(r.challenge_id); }}>
          <Field label="Email or mobile number you gave us"><input value={identifier} onChange={(e) => setIdentifier(e.target.value)} required autoComplete="username" /></Field>
          <button disabled={a.busy}>Send code</button>
        </form>
      ) : (
        <form onSubmit={async (e) => { e.preventDefault(); const r = await a.run(() => api.post(`/v1/portal/${slug}/login/verify`, { challenge_id: challenge, code }, null)); if (r) onSession(r.session); }}>
          <p>If we hold data linked to <strong>{identifier}</strong>, we have sent a 6-digit code.</p>
          <Field label="Code"><input value={code} onChange={(e) => setCode(e.target.value)} inputMode="numeric" pattern="\d{6}" required autoComplete="one-time-code" /></Field>
          <div className="row"><button disabled={a.busy}>Sign in</button><button type="button" className="secondary" onClick={() => setChallenge(null)}>Back</button></div>
        </form>
      )}
      {contact.data && <p className="muted">Questions: {contact.data.contact?.email} {contact.data.contact?.phone}</p>}
    </div>
  );
}

function Dashboard({ slug, token, onExpired }: { slug: string; token: string; onExpired: () => void }) {
  const me = useLoad(() => api.get(`/v1/portal/${slug}/me`, token).catch((e) => { if (e.status === 401) onExpired(); throw e; }), [slug, token]);
  const a = useAction();
  const d = me.data;
  if (!d) return <div className="card"><Err msg={me.error} />Loading…</div>;
  const withdraw = (purposes: string[] | "all") => a.run(() => api.post(`/v1/portal/${slug}/me/consents/withdraw`, { purposes }, token)).then(me.reload);
  const grant = (p: string) => a.run(() => api.post(`/v1/portal/${slug}/me/consents/grant`, { notice_code: "web_signup", purposes: [p], locale: d.locale }, token)).then(me.reload);
  return (
    <>
      <div className="row" style={{ justifyContent: "space-between" }}>
        <h2>{d.data_fiduciary}</h2><button className="secondary" onClick={onExpired}>Sign out</button>
      </div>
      <Err msg={a.error || me.error} />
      <div className="card">
        <h3>How we use your data</h3>
        <p className="muted">Each use needs your consent, except where the law allows it without consent. You can withdraw consent at any time; it takes effect immediately.</p>
        {d.consents.map((c: any) => (
          <div className="purpose" key={c.purpose}>
            <div>
              <strong>{c.title}</strong> {c.is_essential && <span className="badge">needed for the service</span>}
              <div className="muted">Data: {c.data_categories.join(", ")}{c.consent_manager_code ? ` · via consent manager ${c.consent_manager_code}` : ""}</div>
              <div><Badge v={c.status ?? "not given"} /> {c.updated_at && <span className="muted">since {fmtDate(c.updated_at)}</span>}</div>
            </div>
            <div>
              {c.status === "granted" && !c.is_essential && <button className="danger" disabled={a.busy} onClick={() => withdraw([c.purpose])}>Withdraw</button>}
              {c.status !== "granted" && !d.is_minor && <button disabled={a.busy} onClick={() => grant(c.purpose)}>Give consent</button>}
            </div>
          </div>
        ))}
        <p><button className="danger" disabled={a.busy} onClick={() => withdraw("all")}>Withdraw all optional consents</button></p>
        {d.legitimate_uses.length > 0 && <>
          <h3>Uses allowed by law without consent</h3>
          <ul>{d.legitimate_uses.map((l: any) => <li key={l.purpose}>{l.title} <span className="muted">({l.legitimate_use_clause})</span></li>)}</ul>
        </>}
      </div>
      <Requests slug={slug} token={token} requests={d.requests} reload={me.reload} />
      <Guardian slug={slug} token={token} children={d.children} />
      <p className="muted">Data Protection Officer: {d.dpo_contact?.name} · {d.dpo_contact?.email} · {d.dpo_contact?.phone}.
        If you are not satisfied with our response, you may complain to the Data Protection Board of India.</p>
    </>
  );
}

const TYPES: [string, string][] = [["access", "Get a summary of my data"], ["correction", "Correct my data"], ["updating", "Update my data"],
  ["completion", "Complete missing data"], ["erasure", "Erase my data"], ["nomination", "Nominate someone"], ["grievance", "Raise a grievance"]];

function Requests({ slug, token, requests, reload }: { slug: string; token: string; requests: any[]; reload: () => void }) {
  const [type, setType] = useState("access");
  const [text, setText] = useState("");
  const [nominee, setNominee] = useState({ name: "", mobile: "" });
  const a = useAction();
  const submit = async (e: React.FormEvent) => {
    e.preventDefault();
    const details = type === "nomination" ? { nominee_name: nominee.name, nominee_contact: { mobile: nominee.mobile } }
      : type === "grievance" ? { subject: text.slice(0, 80), description: text } : text ? { note: text } : {};
    if (await a.run(() => api.post(`/v1/portal/${slug}/me/requests`, { type, details }, token))) { setText(""); reload(); }
  };
  return (
    <div className="card">
      <h3>Your requests</h3>
      {requests.length ? (
        <table><thead><tr><th>Reference</th><th>Type</th><th>Status</th><th>Due by</th></tr></thead>
          <tbody>{requests.map((r) => <tr key={r.request_id}><td className="mono">{r.reference_no}</td><td>{r.type}</td><td><Badge v={r.status} /></td><td>{fmtDate(r.due_at)}</td></tr>)}</tbody></table>
      ) : <p className="muted">No requests yet.</p>}
      <h3>Make a request</h3>
      <Err msg={a.error} />
      <form onSubmit={submit}>
        <Field label="What do you need?"><select value={type} onChange={(e) => setType(e.target.value)}>{TYPES.map(([v, l]) => <option key={v} value={v}>{l}</option>)}</select></Field>
        {type === "nomination" ? (<>
          <Field label="Nominee name"><input value={nominee.name} onChange={(e) => setNominee({ ...nominee, name: e.target.value })} required /></Field>
          <Field label="Nominee mobile"><input value={nominee.mobile} onChange={(e) => setNominee({ ...nominee, mobile: e.target.value })} required /></Field>
        </>) : <Field label="Details (optional)"><textarea rows={3} value={text} onChange={(e) => setText(e.target.value)} /></Field>}
        {type === "erasure" && <p className="muted">We will erase your data and ask our processors to do the same, except where another law requires us to keep it.</p>}
        <button disabled={a.busy}>Submit</button>
      </form>
    </div>
  );
}

function Guardian({ slug, token, children }: { slug: string; token: string; children: string[] }) {
  const [childRef, setChildRef] = useState("");
  const [method, setMethod] = useState("digilocker");
  const a = useAction();
  const start = async (e: React.FormEvent) => {
    e.preventDefault();
    const r = await a.run(() => api.post(`/v1/portal/${slug}/me/guardian/verify`, { child_ref: childRef, method }, token));
    if (r?.redirect_url) location.assign(r.redirect_url);
  };
  return (
    <div className="card">
      <h3>Consent for a child</h3>
      {children.length > 0 && <p>You are a verified guardian for {children.length} account(s).</p>}
      <p className="muted">If your child has asked to use our service, verify that you are their parent. We check you are an adult through DigiLocker or an age token; we do not store your documents.</p>
      <Err msg={a.error} />
      <form onSubmit={start} className="row">
        <input style={{ flex: 2 }} placeholder="Child's account ID from the request" value={childRef} onChange={(e) => setChildRef(e.target.value)} required />
        <select style={{ flex: 1 }} value={method} onChange={(e) => setMethod(e.target.value)}><option value="digilocker">DigiLocker</option><option value="mock">Test verifier (dev)</option></select>
        <button disabled={a.busy}>Verify me</button>
      </form>
    </div>
  );
}
