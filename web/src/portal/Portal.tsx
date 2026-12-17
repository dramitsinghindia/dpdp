import { useEffect, useState } from "react";
import { useParams } from "react-router-dom";
import { api } from "../api";
import { Badge, Err, Field, fmtDate, useAction, useLoad } from "../ui";
import { initialLang, Lang, LANGS, LOCALE_OF, T, translator } from "./i18n";

const SKEY = "dpdp.portal.session";

export default function Portal() {
  const { slug = "" } = useParams();
  const [session, setSession] = useState<string | null>(sessionStorage.getItem(SKEY));
  const [lang, setLang] = useState<Lang>(initialLang());
  const t = translator(lang);
  document.documentElement.lang = LOCALE_OF[lang];
  const signOut = () => { sessionStorage.removeItem(SKEY); setSession(null); };
  return (
    <div className="portal">
      <div className="row" style={{ justifyContent: "flex-end" }}>
        <label className="muted">{t("language")}{" "}
          <select value={lang} onChange={(e) => { const l = e.target.value as Lang; localStorage.setItem("dpdp.portal.lang", l); setLang(l); }} style={{ width: "auto" }}>
            {LANGS.map(([v, n]) => <option key={v} value={v}>{n}</option>)}</select></label>
      </div>
      {session ? <Dashboard slug={slug} token={session} onExpired={signOut} t={t} lang={lang} />
               : <Login slug={slug} t={t} onSession={(tok) => { sessionStorage.setItem(SKEY, tok); setSession(tok); }} />}
    </div>
  );
}

function Login({ slug, onSession, t }: { slug: string; onSession: (t: string) => void; t: T }) {
  const [identifier, setIdentifier] = useState("");
  const [challenge, setChallenge] = useState<string | null>(null);
  const [code, setCode] = useState("");
  const a = useAction();
  const contact = useLoad(() => api.get(`/v1/public/${slug}/contact`, null), [slug]);
  return (
    <div className="card">
      <h2>{contact.data?.data_fiduciary ?? t("privacy_portal")}</h2>
      <p className="muted">{t("intro")}</p>
      <Err msg={a.error} />
      {!challenge ? (
        <form onSubmit={async (e) => { e.preventDefault(); const r = await a.run(() => api.post(`/v1/portal/${slug}/login/start`, { identifier }, null)); if (r) setChallenge(r.challenge_id); }}>
          <Field label={t("identifier")}><input value={identifier} onChange={(e) => setIdentifier(e.target.value)} required autoComplete="username" /></Field>
          <button disabled={a.busy}>{t("send_code")}</button>
        </form>
      ) : (
        <form onSubmit={async (e) => { e.preventDefault(); const r = await a.run(() => api.post(`/v1/portal/${slug}/login/verify`, { challenge_id: challenge, code }, null)); if (r) onSession(r.session); }}>
          <p>{t("code_sent", { id: identifier })}</p>
          <Field label={t("code")}><input value={code} onChange={(e) => setCode(e.target.value)} inputMode="numeric" pattern="\d{6}" required autoComplete="one-time-code" /></Field>
          <div className="row"><button disabled={a.busy}>{t("sign_in")}</button><button type="button" className="secondary" onClick={() => setChallenge(null)}>{t("back")}</button></div>
        </form>
      )}
      {contact.data && <p className="muted">{t("questions")} {contact.data.contact?.email} {contact.data.contact?.phone}</p>}
    </div>
  );
}

function Dashboard({ slug, token, onExpired, t, lang }: { slug: string; token: string; onExpired: () => void; t: T; lang: Lang }) {
  const me = useLoad(() => api.get(`/v1/portal/${slug}/me`, token).catch((e) => { if (e.status === 401) onExpired(); throw e; }), [slug, token]);
  const a = useAction();
  const d = me.data;
  if (!d) return <div className="card"><Err msg={me.error} />{t("loading")}</div>;
  const withdraw = (purposes: string[] | "all") => a.run(() => api.post(`/v1/portal/${slug}/me/consents/withdraw`, { purposes }, token)).then(me.reload);
  const grant = (p: string) => a.run(() => api.post(`/v1/portal/${slug}/me/consents/grant`, { notice_code: "web_signup", purposes: [p], locale: LOCALE_OF[lang] ?? d.locale }, token)).then(me.reload);
  return (
    <>
      <div className="row" style={{ justifyContent: "space-between" }}>
        <h2>{d.data_fiduciary}</h2><button className="secondary" onClick={onExpired}>{t("sign_out")}</button>
      </div>
      <Err msg={a.error || me.error} />
      <div className="card">
        <h3>{t("how_we_use")}</h3>
        <p className="muted">{t("how_we_use_note")}</p>
        {d.consents.map((c: any) => (
          <div className="purpose" key={c.purpose}>
            <div>
              <strong>{c.title}</strong> {c.is_essential && <span className="badge">{t("needed")}</span>}
              <div className="muted">{t("data")} {c.data_categories.join(", ")}{c.consent_manager_code ? ` · ${t("via_cm")} ${c.consent_manager_code}` : ""}</div>
              <div><Badge v={c.status ?? "not given"} label={t(`s_${c.status ?? "not given"}` as any)} /> {c.updated_at && <span className="muted">{t("since")} {fmtDate(c.updated_at)}</span>}</div>
            </div>
            <div>
              {c.status === "granted" && !c.is_essential && <button className="danger" disabled={a.busy} onClick={() => withdraw([c.purpose])}>{t("withdraw")}</button>}
              {c.status !== "granted" && !d.is_minor && <button disabled={a.busy} onClick={() => grant(c.purpose)}>{t("give_consent")}</button>}
            </div>
          </div>
        ))}
        <p><button className="danger" disabled={a.busy} onClick={() => withdraw("all")}>{t("withdraw_all")}</button></p>
        {d.legitimate_uses.length > 0 && <>
          <h3>{t("legit_uses")}</h3>
          <ul>{d.legitimate_uses.map((l: any) => <li key={l.purpose}>{l.title} <span className="muted">({l.legitimate_use_clause})</span></li>)}</ul>
        </>}
      </div>
      {d.other_bases?.length > 0 && <div className="card"><h3>{t("other_bases")}</h3>
        <ul>{d.other_bases.map((o: any) => <li key={o.purpose}>{o.title} <span className="muted">({o.lawful_basis.replace(/_/g, " ")}{o.basis_note ? `: ${o.basis_note}` : ""})</span></li>)}</ul></div>}
      {d.privacy_choices?.available && <Choices slug={slug} token={token} c={d.privacy_choices} reload={me.reload} t={t} />}
      <Requests slug={slug} token={token} requests={d.requests} rights={d.rights} reload={me.reload} t={t} />
      <Guardian slug={slug} token={token} children={d.children} t={t} />
      <p className="muted">{t("dpo")} {d.dpo_contact?.name} · {d.dpo_contact?.email} · {d.dpo_contact?.phone}. {d.regulator ? t("complain_to", { r: d.regulator }) : t("board")}</p>
    </>
  );
}

const TYPES = ["access", "correction", "updating", "completion", "erasure", "nomination", "grievance"] as const;

function Choices({ slug, token, c, reload, t }: { slug: string; token: string; c: any; reload: () => void; t: T }) {
  const a = useAction();
  const gpc = (navigator as any).globalPrivacyControl === true;
  const set = (kind: string, opted_out: boolean, viaGpc = false) =>
    a.run(() => api.post(`/v1/portal/${slug}/me/privacy-choices`, { kind, opted_out, gpc: viaGpc }, token)).then(reload);
  useEffect(() => { if (gpc && !c.sale_share) set("sale_share", true, true); }, [gpc, c.sale_share]); // eslint-disable-line react-hooks/exhaustive-deps
  const row = (kind: "sale_share" | "sensitive", label: string) => (
    <div className="purpose" key={kind}>
      <div><strong>{label}</strong><div>{c[kind] ? <Badge v="granted" label={t("opted_out")} /> : null}</div></div>
      <div>{c[kind] ? (!(gpc && kind === "sale_share") && <button className="secondary" disabled={a.busy} onClick={() => set(kind, false)}>{t("opt_back_in")}</button>)
                    : <button disabled={a.busy} onClick={() => set(kind, true)}>{t("opt_out")}</button>}</div>
    </div>);
  return (
    <div className="card">
      <h3>{t("privacy_choices")}</h3>
      <Err msg={a.error} />
      {gpc && <p className="muted">{t("gpc_seen")}</p>}
      {row("sale_share", t("dns"))}
      {row("sensitive", t("limit_sensitive"))}
    </div>
  );
}

function Requests({ slug, token, requests, rights, reload, t }: { slug: string; token: string; requests: any[]; rights?: { type: string; label: string }[]; reload: () => void; t: T }) {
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
      <h3>{t("your_requests")}</h3>
      {requests.length ? (
        <table><thead><tr><th>{t("reference")}</th><th>{t("type")}</th><th>{t("status")}</th><th>{t("due_by")}</th></tr></thead>
          <tbody>{requests.map((r) => <tr key={r.request_id}><td className="mono">{r.reference_no}</td><td>{rights?.find((x) => x.type === r.type)?.label ?? t(`t_${r.type}` as any)}</td><td><Badge v={r.status} /></td><td>{fmtDate(r.due_at)}</td></tr>)}</tbody></table>
      ) : <p className="muted">{t("no_requests")}</p>}
      <h3>{t("make_request")}</h3>
      <Err msg={a.error} />
      <form onSubmit={submit}>
        <Field label={t("what_need")}><select value={type} onChange={(e) => setType(e.target.value)}>{rights ? rights.map((r) => <option key={r.type} value={r.type}>{r.label}</option>) : TYPES.map((v) => <option key={v} value={v}>{t(`t_${v}`)}</option>)}</select></Field>
        {type === "nomination" ? (<>
          <Field label={t("nominee_name")}><input value={nominee.name} onChange={(e) => setNominee({ ...nominee, name: e.target.value })} required /></Field>
          <Field label={t("nominee_mobile")}><input value={nominee.mobile} onChange={(e) => setNominee({ ...nominee, mobile: e.target.value })} required /></Field>
        </>) : <Field label={t("details_optional")}><textarea rows={3} value={text} onChange={(e) => setText(e.target.value)} /></Field>}
        {type === "erasure" && <p className="muted">{t("erasure_note")}</p>}
        <button disabled={a.busy}>{t("submit")}</button>
      </form>
    </div>
  );
}

function Guardian({ slug, token, children, t }: { slug: string; token: string; children: string[]; t: T }) {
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
      <h3>{t("child_consent")}</h3>
      {children.length > 0 && <p>{t("guardian_of", { n: children.length })}</p>}
      <p className="muted">{t("guardian_note")}</p>
      <Err msg={a.error} />
      <form onSubmit={start} className="row">
        <input aria-label={t("child_id")} style={{ flex: 2 }} placeholder={t("child_id")} value={childRef} onChange={(e) => setChildRef(e.target.value)} required />
        <select aria-label={t("verify_me")} style={{ flex: 1 }} value={method} onChange={(e) => setMethod(e.target.value)}><option value="digilocker">DigiLocker</option><option value="mock">{t("test_verifier")}</option></select>
        <button disabled={a.busy}>{t("verify_me")}</button>
      </form>
    </div>
  );
}
