import { useState } from "react";
import { Link, useNavigate, useParams } from "react-router-dom";
import { api, qs } from "../api";
import { Badge, Err, Field, Table, download, fmt, fmtDate, useAction, useLoad } from "../ui";

// ------------------------------------------------------------------ dashboard
export function Dashboard() {
  const d = useLoad(() => api.get("/v1/dashboard"));
  const x = d.data;
  const stat = (v: any, l: string, warn = false) => <div className="stat"><div className="v" style={warn && v ? { color: "var(--bad)" } : {}}>{v ?? "—"}</div><div className="l">{l}</div></div>;
  return (
    <>
      <h2>DPO dashboard</h2>
      <Err msg={d.error} />
      {x && <>
        <div className="grid">
          {stat(x.open_breaches.length, "Open breaches", true)}
          {stat(x.dsar.overdue, "Requests past due", true)}
          {stat(x.dsar.due_7d, "Requests due in 7 days")}
          {stat(x.withdrawal_halts.overdue, "Withdrawals not confirmed halted", true)}
          {stat(x.erasure.pending_receipts, "Erasure receipts pending")}
          {stat(x.erasure.on_hold, "Erasures on legal hold")}
          {stat(x.vendors.high_risk, "High-risk processors", true)}
          {stat(x.dpias.review_due, "DPIAs due for review")}
          {stat(x.consent.principals, "Data Principals")}
          {stat(x.consent.withdrawn, "Withdrawn consents")}
        </div>
        <div className="card" style={{ marginTop: 16 }}>
          <h3>Breach clocks</h3>
          <Table rows={x.open_breaches} empty="No open breaches." cols={[
            ["Reference", (b: any) => <Link to={`/console/breaches`}>{b.reference_no}</Link>], ["Severity", (b: any) => <Badge v={b.severity} />],
            ["Status", (b: any) => <Badge v={b.status} />], ["Report due", (b: any) => fmt(b.report_due_effective_at)],
            ["Hours left", (b: any) => <strong style={{ color: Number(b.hours_remaining) < 12 ? "var(--bad)" : undefined }}>{b.hours_remaining}</strong>]]} />
        </div>
        <div className="card">
          <h3>Notice language coverage</h3>
          <Table rows={x.notice_locale_coverage} cols={[["Notice", (n: any) => `${n.notice_code} v${n.version}`],
            ["Locales", (n: any) => <Badge v={n.locales >= n.required ? "complete" : `${n.locales}/${n.required}`} />]]} />
        </div>
      </>}
    </>
  );
}

// ------------------------------------------------------------------ rights
export function Requests() {
  const [status, setStatus] = useState("");
  const [overdue, setOverdue] = useState(false);
  const r = useLoad(() => api.get(`/v1/rights/requests${qs({ status, overdue })}`), [status, overdue]);
  return (
    <>
      <h2>Rights requests and grievances</h2>
      <div className="row card">
        <select aria-label="Filter by status" style={{ width: 220 }} value={status} onChange={(e) => setStatus(e.target.value)}>
          <option value="">All statuses</option>{["received", "in_progress", "awaiting_processor", "awaiting_requester", "on_hold_legal", "fulfilled", "partially_fulfilled", "rejected"].map((s) => <option key={s}>{s}</option>)}
        </select>
        <label className="row" style={{ margin: 0 }}><input type="checkbox" style={{ width: "auto" }} checked={overdue} onChange={(e) => setOverdue(e.target.checked)} /> Past due only</label>
      </div>
      <Err msg={r.error} />
      <div className="card"><Table rows={r.data} cols={[
        ["Reference", (x: any) => <Link to={`/console/requests/${x.request_id}`}>{x.reference_no}</Link>], ["Type", (x: any) => x.type],
        ["Law", (x: any) => <span className="mono">{x.regime}</span>],
        ["Status", (x: any) => <Badge v={x.status} />], ["Received", (x: any) => fmtDate(x.received_at)],
        ["Due", (x: any) => <span style={{ color: new Date(x.due_at) < new Date() ? "var(--bad)" : undefined }}>{fmtDate(x.due_at)}</span>],
        ["Escalation", (x: any) => (x.escalation_level ? <Badge v={`level ${x.escalation_level}`} /> : "—")]]} /></div>
    </>
  );
}

export function RequestDetail() {
  const { id } = useParams();
  const r = useLoad(() => api.get(`/v1/rights/requests/${id}`), [id]);
  const a = useAction();
  const [summary, setSummary] = useState("");
  const x = r.data;
  if (!x) return <Err msg={r.error} />;
  const task = (t: any, status: string) => a.run(async () => {
    const reason = status === "excepted" ? prompt("Reason the principal will be told (e.g. statutory retention under ...)") : null;
    if (status === "excepted" && !reason) return;
    await api.post(`/v1/rights/requests/${id}/tasks/${t.task_id}`, { status, exception_reason: reason });
    r.reload();
  });
  return (
    <>
      <h2>{x.reference_no} · {x.type}</h2>
      <Err msg={a.error} />
      <div className="card">
        <p><Badge v={x.status} /> received {fmt(x.received_at)}, due {fmt(x.due_at)} · law <span className="mono">{x.regime}</span> · channel {x.channel} · acting as {x.acting_as}</p>
        {x.ack_due_at && <p className="muted">Acknowledgement due {fmt(x.ack_due_at)} (sent automatically when the request arrived).</p>}
        {x.extended_at && <p className="muted">Deadline extended on {fmt(x.extended_at)}: {x.extension_reason}</p>}
        {x.paused_at && <p className="muted">Clock paused since {fmt(x.paused_at)} while waiting for the requester.</p>}
        {Object.keys(x.details).length > 0 && <pre>{JSON.stringify(x.details, null, 2)}</pre>}
        {x.type === "access" && <button className="secondary" onClick={() => a.run(async () => download(`${x.reference_no}-access.json`, JSON.stringify(await api.get(`/v1/rights/requests/${id}/access-report`), null, 2)))}>Download access report</button>}
      </div>
      <div className="card">
        <h3>Fulfilment tasks</h3>
        <Table rows={x.tasks} empty="No per-system tasks (handled by erasure cascade or ticket only)." cols={[
          ["System", (t: any) => t.system], ["Asset", (t: any) => <span className="mono">{t.locator}</span>], ["Action", (t: any) => t.action],
          ["Status", (t: any) => <Badge v={t.status} />],
          ["", (t: any) => t.status === "open" && <div className="row"><button disabled={a.busy} onClick={() => task(t, "done")}>Done</button><button className="secondary" disabled={a.busy} onClick={() => task(t, "excepted")}>Exception</button></div>]]} />
      </div>
      <div className="card">
        <h3>SLA</h3>
        <Table rows={x.sla_events} empty="No SLA events yet." cols={[["Event", (e: any) => e.event], ["At", (e: any) => fmt(e.at)]]} />
      </div>
      {!x.closed_at && <div className="card">
        <h3>Close</h3>
        <Field label="Summary sent to the Data Principal"><textarea rows={3} value={summary} onChange={(e) => setSummary(e.target.value)} /></Field>
        <div className="row">
          {["fulfilled", "partially_fulfilled", "rejected"].map((s) => <button key={s} disabled={a.busy || !summary} className={s === "rejected" ? "danger" : ""}
            onClick={() => a.run(() => api.post(`/v1/rights/requests/${id}/close`, { status: s, summary })).then(r.reload)}>{s.replace("_", " ")}</button>)}
          <button className="secondary" disabled={a.busy} onClick={() => a.run(() => api.post(`/v1/rights/requests/${id}/escalate`)).then(r.reload)}>Escalate to DPO</button>
          {x.regime !== "dpdp" && !x.extended_at && !x.paused_at && <button className="secondary" disabled={a.busy} onClick={() => { const reason = prompt("Reason for the extension (sent to the requester)"); if (reason) a.run(() => api.post(`/v1/rights/requests/${id}/extend`, { reason })).then(r.reload); }}>Extend deadline</button>}
          {x.regime === "uk_gdpr" && !x.paused_at && <button className="secondary" disabled={a.busy} onClick={() => { const what = prompt("What do you need from the requester?"); if (what) a.run(() => api.post(`/v1/rights/requests/${id}/await-requester`, { what })).then(r.reload); }}>Pause clock: need info</button>}
          {x.paused_at && <button className="secondary" disabled={a.busy} onClick={() => a.run(() => api.post(`/v1/rights/requests/${id}/resume`)).then(r.reload)}>Requester answered: resume</button>}
        </div>
      </div>}
    </>
  );
}

// ------------------------------------------------------------------ breaches
export function Breaches() {
  const nav = useNavigate();
  const list = useLoad(() => api.get("/v1/breaches"));
  const a = useAction();
  const now = new Date().toISOString().slice(0, 16);
  const [f, setF] = useState({ title: "", detected_at: now, aware_at: now, nature: "unauthorised_access", data_categories: "contact", affected_principals_est: "", data_encrypted: "false", description: "", is_drill: false, cyber_category: "", protected_systems: "" });
  const laws = useLoad(() => api.get("/v1/admin/regimes"));
  const certIn = useLoad(() => (laws.data?.regimes?.includes("cert_in") ? api.get("/v1/regimes/cert_in") : Promise.resolve(null)), [laws.data]);
  const psys = useLoad(() => (laws.data?.regimes?.includes("it_act_70") ? api.get("/v1/security/protected-systems") : Promise.resolve([])), [laws.data]);
  const create = (e: React.FormEvent) => { e.preventDefault(); a.run(() => api.post("/v1/breaches", { ...f, detected_at: new Date(f.detected_at).toISOString(), aware_at: new Date(f.aware_at).toISOString(),
    data_categories: f.data_categories.split(",").map((s) => s.trim()).filter(Boolean), affected_principals_est: f.affected_principals_est ? Number(f.affected_principals_est) : null,
    data_encrypted: f.data_encrypted === "true", cyber_category: f.cyber_category || null,
    protected_systems: f.protected_systems ? [f.protected_systems] : [] })).then((r: any) => r && nav(`/console/breaches/${r.incident_id}`)); };
  return (
    <>
      <h2>Personal data breaches</h2>
      <div className="card"><Table rows={list.data} empty="No incidents recorded." cols={[
        ["Reference", (b: any) => <Link to={`/console/breaches/${b.incident_id}`}>{b.reference_no}</Link>], ["Title", (b: any) => <>{b.title} {b.is_drill && <Badge v="drill" />}</>],
        ["Severity", (b: any) => <Badge v={b.severity} />], ["Status", (b: any) => <Badge v={b.status} />],
        ["Aware at", (b: any) => fmt(b.aware_at)], ["Board report due", (b: any) => fmt(b.report_due_effective_at)]]} /></div>
      <div className="card">
        <h3>Report a breach</h3>
        <p className="muted">Every personal data breach must be intimated to affected Data Principals and the Board. The 72-hour clock starts at "aware at".</p>
        <Err msg={a.error} />
        <form onSubmit={create}>
          <Field label="Title"><input required value={f.title} onChange={(e) => setF({ ...f, title: e.target.value })} /></Field>
          <div className="row">
            <Field label="Detected at"><input type="datetime-local" value={f.detected_at} onChange={(e) => setF({ ...f, detected_at: e.target.value })} /></Field>
            <Field label="Aware at (clock starts)"><input type="datetime-local" value={f.aware_at} onChange={(e) => setF({ ...f, aware_at: e.target.value })} /></Field>
            <Field label="Nature"><select value={f.nature} onChange={(e) => setF({ ...f, nature: e.target.value })}>{["unauthorised_access", "unauthorised_disclosure", "loss", "alteration", "destruction", "unavailability"].map((n) => <option key={n}>{n}</option>)}</select></Field>
          </div>
          <div className="row">
            <Field label="Data categories (comma separated)"><input value={f.data_categories} onChange={(e) => setF({ ...f, data_categories: e.target.value })} /></Field>
            <Field label="Affected principals (estimate)"><input type="number" value={f.affected_principals_est} onChange={(e) => setF({ ...f, affected_principals_est: e.target.value })} /></Field>
            <Field label="Data encrypted?"><select value={f.data_encrypted} onChange={(e) => setF({ ...f, data_encrypted: e.target.value })}><option value="false">No / unknown</option><option value="true">Yes</option></select></Field>
          </div>
          {(certIn.data || (psys.data && psys.data.length > 0)) && <div className="row">
            {certIn.data && <Field label="CERT-In incident type (6-hour report)"><select value={f.cyber_category} onChange={(e) => setF({ ...f, cyber_category: e.target.value })}>
              <option value="">Choose…</option>{certIn.data.incident_categories.map((c: string) => <option key={c} value={c}>{c}</option>)}</select></Field>}
            {psys.data && psys.data.length > 0 && <Field label="Protected system affected (NCIIPC)"><select value={f.protected_systems} onChange={(e) => setF({ ...f, protected_systems: e.target.value })}>
              <option value="">None</option>{psys.data.map((s: any) => <option key={s.code} value={s.code}>{s.name}</option>)}</select></Field>}
          </div>}
          <Field label="What happened"><textarea rows={3} value={f.description} onChange={(e) => setF({ ...f, description: e.target.value })} /></Field>
          <label className="row" style={{ alignItems: "center", gap: 8, marginBottom: 12 }}><input type="checkbox" checked={f.is_drill} onChange={(e) => setF({ ...f, is_drill: e.target.checked })} style={{ width: "auto" }} />
            This is a drill (runs the full workflow; nothing is sent to principals, the Board or subscribers)</label>
          <button disabled={a.busy}>{f.is_drill ? "Start drill" : "Record incident and start clock"}</button>
        </form>
      </div>
    </>
  );
}

const DRAFT_FIELDS: Record<string, string[]> = {
  principals: ["description", "consequences", "mitigation", "safety_steps"],
  board_initial: ["description", "location", "likely_impact"],
  board_detailed: ["facts", "circumstances", "reasons", "mitigation_measures", "findings_on_person_responsible", "remedial_measures"],
};

export function BreachDetail() {
  const { id } = useParams();
  const b = useLoad(() => api.get(`/v1/breaches/${id}`), [id]);
  const a = useAction();
  const [recipient, setRecipient] = useState("principals");
  const [facts, setFacts] = useState<Record<string, string>>({});
  const [patch, setPatch] = useState({ root_cause: "", mitigation: "" });
  const x = b.data;
  if (!x) return <Err msg={b.error} />;
  const act = (fn: () => Promise<any>) => a.run(fn).then(b.reload);
  return (
    <>
      <h2>{x.reference_no} · {x.title} {x.is_drill && <Badge v="drill" />}</h2>
      <Err msg={a.error} />
      <div className="grid">
        <div className="stat"><div className="v">{x.clock.hours_remaining ?? "filed"}</div><div className="l">Hours to detailed report</div></div>
        <div className="stat"><div className="v"><Badge v={x.severity} /></div><div className="l">Severity</div></div>
        <div className="stat"><div className="v">{x.affected.notified}/{x.affected.identified}</div><div className="l">Principals notified / identified</div></div>
        <div className="stat"><div className="v"><Badge v={x.status} /></div><div className="l">Status</div></div>
      </div>
      {x.obligations?.length > 0 && <div className="card" style={{ marginTop: 16 }}>
        <h3>Notification duties by law</h3>
        <Table rows={x.obligations} cols={[["Law", (o: any) => <span className="mono">{o.regime}</span>], ["Duty", (o: any) => <>{o.label} <span className="muted">{o.ref}</span></>],
          ["Due", (o: any) => o.due_at ? <span style={{ color: o.status === "open" && new Date(o.due_at) < new Date() ? "var(--bad)" : undefined }}>{fmt(o.due_at)}</span> : (o.due_rule || "").replace(/_/g, " ").replace("after:", "after ")],
          ["When", (o: any) => (o.condition || "always").replace(/_/g, " ")], ["Status", (o: any) => <Badge v={o.status} />],
          ["", (o: any) => o.status === "open" && o.regime !== "dpdp" && <div className="row">
            <button disabled={a.busy} onClick={() => { const note = prompt("What was sent, and its reference"); if (note) act(() => api.post(`/v1/breaches/${id}/obligations/${o.obligation_id}`, { status: "done", note })); }}>Done</button>
            <button className="secondary" disabled={a.busy} onClick={() => { const note = prompt("Why it is not required (kept as evidence)"); if (note) act(() => api.post(`/v1/breaches/${id}/obligations/${o.obligation_id}`, { status: "not_required", note })); }}>Not required</button></div>]]} />
        <p className="muted">DPDP duties are completed by sending the intimations below.</p>
      </div>}
      <div className="card" style={{ marginTop: 16 }}>
        <h3>Intimations</h3>
        <Table rows={x.intimations} empty="No intimations drafted." cols={[["Recipient", (i: any) => i.recipient], ["Status", (i: any) => <Badge v={i.status} />],
          ["Approved by", (i: any) => i.approved_by ?? "—"], ["Sent", (i: any) => fmt(i.sent_at)],
          ["", (i: any) => <div className="row">
            {i.status === "draft" && <button disabled={a.busy} onClick={() => act(() => api.post(`/v1/breaches/${id}/intimations/${i.intimation_id}/approve`))}>Approve (DPO)</button>}
            {i.status === "approved" && <button disabled={a.busy} onClick={() => act(() => api.post(`/v1/breaches/${id}/intimations/${i.intimation_id}/send`, { external_ref: i.recipient.startsWith("board") ? prompt("Board acknowledgement number, if filed on the portal") : null }))}>Send</button>}
          </div>]]} />
        <h3>Draft a new intimation</h3>
        <Field label="Recipient"><select value={recipient} onChange={(e) => { setRecipient(e.target.value); setFacts({}); }}>
          <option value="principals">Affected Data Principals</option><option value="board_initial">Board: intimation without delay</option><option value="board_detailed">Board: detailed report (72 hours)</option></select></Field>
        {DRAFT_FIELDS[recipient].map((k) => <Field key={k} label={k.replace(/_/g, " ")}><textarea rows={2} value={facts[k] || ""} onChange={(e) => setFacts({ ...facts, [k]: e.target.value })} /></Field>)}
        <button disabled={a.busy} onClick={() => act(() => api.post(`/v1/breaches/${id}/intimations`, { recipient, facts }))}>Save draft</button>
      </div>
      <div className="card">
        <h3>Investigation</h3>
        <Field label="Root cause"><textarea rows={2} defaultValue={x.root_cause || ""} onChange={(e) => setPatch({ ...patch, root_cause: e.target.value })} /></Field>
        <Field label="Mitigation"><textarea rows={2} defaultValue={x.mitigation || ""} onChange={(e) => setPatch({ ...patch, mitigation: e.target.value })} /></Field>
        <div className="row">
          <button disabled={a.busy} onClick={() => act(() => api.patch(`/v1/breaches/${id}`, Object.fromEntries(Object.entries(patch).filter(([, v]) => v))))}>Save</button>
          <button className="secondary" disabled={a.busy} onClick={() => act(() => api.patch(`/v1/breaches/${id}`, { status: "contained", note: "Contained" }))}>Mark contained</button>
          <button className="secondary" disabled={a.busy} onClick={() => { const until = prompt("Extension requested until (YYYY-MM-DDTHH:MM)"); const reason = until && prompt("Reason for the Board"); if (until && reason) act(() => api.post(`/v1/breaches/${id}/extensions`, { requested_until: new Date(until).toISOString(), reason })); }}>Request extension</button>
          {x.is_drill && <button className="secondary" onClick={() => a.run(async () => download(`${x.reference_no}-drill-report.json`, JSON.stringify(await api.get(`/v1/breaches/${id}/drill-report`), null, 2)))}>Drill report</button>}
          <button className="secondary" disabled={a.busy} onClick={() => { const r = x.clock.detailed_report_sent_at ? "" : prompt("No detailed report filed. Why is this being closed? (at least 20 characters)"); if (r !== null) act(() => api.patch(`/v1/breaches/${id}`, r ? { status: "closed", dismissed_reason: r } : { status: "closed" })); }}>Close incident</button>
          {x.obligations?.some((o: any) => o.regime === "cert_in") && <button className="secondary" onClick={() => a.run(async () => download(`${x.reference_no}-cert-in-facts.json`, JSON.stringify(await api.get(`/v1/breaches/${id}/cert-in-report`), null, 2)))}>CERT-In report facts</button>}
          <button className="secondary" onClick={() => a.run(async () => download(`${x.reference_no}-evidence.json`, JSON.stringify(await api.get(`/v1/breaches/${id}/evidence-pack`), null, 2)))}>Evidence pack</button>
        </div>
        {x.extensions.map((e: any) => <p key={e.extension_id}>Extension to {fmt(e.requested_until)}: <Badge v={e.board_decision} />
          {e.board_decision === "pending" && <> <button className="secondary" onClick={() => act(() => api.post(`/v1/breaches/${id}/extensions/${e.extension_id}/decision`, { decision: "granted", granted_until: e.requested_until }))}>Record grant</button>
            <button className="secondary" onClick={() => act(() => api.post(`/v1/breaches/${id}/extensions/${e.extension_id}/decision`, { decision: "denied" }))}>Record denial</button></>}</p>)}
      </div>
    </>
  );
}

// ------------------------------------------------------------------ consent
export function ConsentPage() {
  const purposes = useLoad(() => api.get("/v1/purposes"));
  const notices = useLoad(() => api.get("/v1/notices"));
  const a = useAction();
  const [p, setP] = useState({ code: "", title: "", data_categories: "", lawful_basis: "consent", legitimate_use_clause: "", basis_note: "", opt_out_category: "", tags: "", is_essential: false });
  const laws = useLoad(() => api.get("/v1/admin/regimes"));
  const multi = (laws.data?.regimes || ["dpdp"]).some((c: string) => c !== "dpdp");
  return (
    <>
      <h2>Consent and notices</h2>
      <Err msg={a.error || purposes.error} />
      <div className="card">
        <h3>Purposes</h3>
        <Table rows={purposes.data} cols={[["Code", (x: any) => <span className="mono">{x.code}</span>], ["Title", (x: any) => x.title],
          ["Basis", (x: any) => x.lawful_basis === "consent" ? "consent" : x.lawful_basis === "legitimate_use" ? `legitimate use (${x.legitimate_use_clause})` : `${x.lawful_basis.replace(/_/g, " ")}${x.basis_note ? ` (${x.basis_note})` : ""}${x.opt_out_category ? ` · ${x.opt_out_category}` : ""}`],
          ["Data", (x: any) => x.data_categories.join(", ")], ["Tags", (x: any) => x.tags.join(", ") || "—"], ["Essential", (x: any) => (x.is_essential ? "yes" : "")]]} />
        <h3>Add purpose</h3>
        <form className="row" onSubmit={(e) => { e.preventDefault(); a.run(() => api.post("/v1/purposes", { ...p, data_categories: p.data_categories.split(",").map((s) => s.trim()).filter(Boolean),
          tags: p.tags.split(",").map((s) => s.trim()).filter(Boolean), legitimate_use_clause: p.legitimate_use_clause || null, basis_note: p.basis_note || null, opt_out_category: p.opt_out_category || null })).then(purposes.reload); }}>
          <input aria-label="code (snake_case)" placeholder="code (snake_case)" value={p.code} onChange={(e) => setP({ ...p, code: e.target.value })} style={{ flex: 1 }} required />
          <input aria-label="Title" placeholder="Title" value={p.title} onChange={(e) => setP({ ...p, title: e.target.value })} style={{ flex: 2 }} required />
          <input aria-label="data categories" placeholder="data categories" value={p.data_categories} onChange={(e) => setP({ ...p, data_categories: e.target.value })} style={{ flex: 2 }} required />
          <select aria-label="Lawful basis" value={p.lawful_basis} onChange={(e) => setP({ ...p, lawful_basis: e.target.value })} style={{ flex: 1 }}><option value="consent">consent</option><option value="legitimate_use">legitimate use (DPDP)</option>
            {multi && ["contract", "legal_obligation", "vital_interests", "public_task", "legitimate_interests", "notice"].map((b) => <option key={b} value={b}>{b.replace(/_/g, " ")}</option>)}</select>
          {multi && !["consent", "legitimate_use"].includes(p.lawful_basis) && <input aria-label="Basis detail, e.g. the interest pursued" placeholder="Basis detail, e.g. the interest pursued" value={p.basis_note} onChange={(e) => setP({ ...p, basis_note: e.target.value })} style={{ flex: 1 }} />}
          {multi && <select aria-label="CCPA opt-out category" value={p.opt_out_category} onChange={(e) => setP({ ...p, opt_out_category: e.target.value })} style={{ flex: 1 }} title="CCPA: does this purpose sell or share data, or use sensitive data?">
            <option value="">not sold/shared</option><option value="sale">sells data (CCPA)</option><option value="share">shares for ads (CCPA)</option><option value="sensitive">sensitive data (CCPA)</option></select>}
          {p.lawful_basis === "legitimate_use" && <input aria-label="Section 7 clause" placeholder="Section 7 clause" value={p.legitimate_use_clause} onChange={(e) => setP({ ...p, legitimate_use_clause: e.target.value })} style={{ flex: 1 }} />}
          <input aria-label="tags: profiling, targeted_ads" placeholder="tags: profiling, targeted_ads" value={p.tags} onChange={(e) => setP({ ...p, tags: e.target.value })} style={{ flex: 2 }} />
          <label className="row" style={{ margin: 0 }}><input type="checkbox" style={{ width: "auto" }} checked={p.is_essential} onChange={(e) => setP({ ...p, is_essential: e.target.checked })} /> essential</label>
          <button disabled={a.busy}>Add</button>
        </form>
      </div>
      <div className="card">
        <h3>Notices</h3>
        <Table rows={notices.data} cols={[["Notice", (n: any) => n.notice_code], ["Version", (n: any) => n.version], ["Status", (n: any) => <Badge v={n.status} />],
          ["Locales", (n: any) => n.locales], ["Content hash", (n: any) => <span className="mono">{n.content_hash?.slice(0, 16)}…</span>], ["Published", (n: any) => fmt(n.published_at)],
          ["", (n: any) => n.status === "draft" && <button disabled={a.busy} onClick={() => a.run(() => api.post(`/v1/notices/${n.notice_code}/versions/${n.version}/publish`, {})).then(notices.reload)}>Publish</button>]]} />
        <p className="muted">Drafts are created through the API (POST /v1/notices) by your content team, with one item per purpose per locale. Publishing checks all 23 languages are present.</p>
      </div>
    </>
  );
}

// ------------------------------------------------------------------ erasure
export function Erasure() {
  const c = useLoad(() => api.get("/v1/erasure/cascades"));
  const holds = useLoad(() => api.get("/v1/legal-holds"));
  const a = useAction();
  const [h, setH] = useState({ reference: "", reason: "", principal_ref: "", system_code: "" });
  return (
    <>
      <h2>Retention and erasure</h2>
      <Err msg={a.error || c.error} />
      <div className="card"><h3>Erasure cascades</h3><Table rows={c.data} cols={[
        ["Started", (x: any) => fmt(x.created_at)], ["Trigger", (x: any) => `${x.trigger_type}${x.trigger_ref ? ` · ${x.trigger_ref}` : ""}`],
        ["Status", (x: any) => <Badge v={x.status} />], ["Erase after", (x: any) => fmt(x.execute_after)],
        ["Tasks", (x: any) => `${x.done}/${x.total} done${x.excepted ? `, ${x.excepted} excepted` : ""}${x.failed ? `, ${x.failed} failed` : ""}`]]} /></div>
      <div className="card"><h3>Legal holds</h3>
        <Table rows={holds.data} empty="No legal holds." cols={[["Reference", (x: any) => x.reference], ["Reason", (x: any) => x.reason], ["Placed", (x: any) => fmt(x.placed_at)],
          ["Released", (x: any) => fmt(x.released_at)], ["", (x: any) => !x.released_at && <button className="secondary" onClick={() => a.run(() => api.post(`/v1/legal-holds/${x.hold_id}/release`)).then(() => { holds.reload(); c.reload(); })}>Release</button>]]} />
        <h3>Place a hold</h3>
        <form className="row" onSubmit={(e) => { e.preventDefault(); a.run(() => api.post("/v1/legal-holds", { ...h, principal_ref: h.principal_ref || null, system_code: h.system_code || null })).then(holds.reload); }}>
          <input aria-label="Reference (case no.)" placeholder="Reference (case no.)" value={h.reference} onChange={(e) => setH({ ...h, reference: e.target.value })} required style={{ flex: 1 }} />
          <input aria-label="Reason" placeholder="Reason" value={h.reason} onChange={(e) => setH({ ...h, reason: e.target.value })} required style={{ flex: 2 }} />
          <input aria-label="Principal ref (optional)" placeholder="Principal ref (optional)" value={h.principal_ref} onChange={(e) => setH({ ...h, principal_ref: e.target.value })} style={{ flex: 1 }} />
          <input aria-label="System code (optional)" placeholder="System code (optional)" value={h.system_code} onChange={(e) => setH({ ...h, system_code: e.target.value })} style={{ flex: 1 }} />
          <button disabled={a.busy}>Place hold</button>
        </form>
      </div>
    </>
  );
}

// ------------------------------------------------------------------ inventory
export function Inventory() {
  const g = useLoad(() => api.get("/v1/inventory/lineage"));
  const r = useLoad(() => api.get("/v1/inventory/ropa"));
  const toCsv = (rows: any[]) => {
    const cols = Object.keys(rows[0] || {});
    const esc = (v: any) => `"${String(Array.isArray(v) ? v.join("; ") : v ?? "").replace(/"/g, '""')}"`;
    return [cols.join(","), ...rows.map((x) => cols.map((c) => esc(x[c])).join(","))].join("\n");
  };
  return (
    <>
      <h2>Data map and Record of Processing</h2>
      <Err msg={g.error || r.error} />
      <div className="card"><h3>Lineage: purpose → data asset → processor</h3>{g.data && <Lineage g={g.data} />}</div>
      <div className="card">
        <div className="row" style={{ justifyContent: "space-between" }}><h3>RoPA</h3>
          {r.data && <button className="secondary" onClick={() => download("ropa.csv", toCsv(r.data!), "text/csv")}>Export CSV</button>}</div>
        <Table rows={r.data} cols={[["Purpose", (x: any) => x.title], ["Basis", (x: any) => x.lawful_basis], ["Data", (x: any) => x.data_categories.join(", ")],
          ["Systems", (x: any) => x.systems.join(", ") || "—"], ["Processors", (x: any) => x.processors.join(", ") || "—"],
          ["Cross-border", (x: any) => (x.cross_border ? <Badge v="yes" /> : "no")], ["Retention", (x: any) => x.retention || "—"]]} />
      </div>
    </>
  );
}

function Lineage({ g }: { g: { nodes: any[]; edges: any[] } }) {
  const cols = ["purpose", "asset", "processor"].map((t) => g.nodes.filter((n) => n.type === t));
  const W = 960, colX = [20, 360, 700], bw = 240, bh = 34, gap = 12;
  const pos: Record<string, { x: number; y: number }> = {};
  cols.forEach((c, i) => c.forEach((n, j) => (pos[n.id] = { x: colX[i], y: 40 + j * (bh + gap) })));
  const H = 60 + Math.max(1, ...cols.map((c) => c.length)) * (bh + gap);
  const fill = { purpose: "#e8f0fc", asset: "#f3f4f7", processor: "#fdf0d9" } as Record<string, string>;
  return (
    <svg viewBox={`0 0 ${W} ${H}`} width="100%" role="img" aria-label="Data lineage">
      {["Purposes", "Data assets", "Processors"].map((t, i) => <text key={t} x={colX[i]} y={22} fontSize={13} fontWeight={600} fill="#5b6575">{t}</text>)}
      {g.edges.map((e, i) => { const a = pos[e.from], b = pos[e.to]; if (!a || !b) return null;
        return <path key={i} d={`M${a.x + bw} ${a.y + bh / 2} C${a.x + bw + 50} ${a.y + bh / 2} ${b.x - 50} ${b.y + bh / 2} ${b.x} ${b.y + bh / 2}`}
          fill="none" stroke={e.cross_border ? "#b3261e" : "#9aa4b4"} strokeWidth={1.2} strokeDasharray={e.cross_border ? "4 3" : undefined} />; })}
      {g.nodes.map((n) => { const p = pos[n.id]; if (!p) return null;
        return <g key={n.id}><rect x={p.x} y={p.y} width={bw} height={bh} rx={6} fill={fill[n.type]} stroke="#c9d0dc" />
          <text x={p.x + 10} y={p.y + 21} fontSize={12} fill="#1d2430">{String(n.label).slice(0, 34)}</text></g>; })}
    </svg>
  );
}

// ------------------------------------------------------------------ vendors
export function Vendors() {
  const v = useLoad(() => api.get("/v1/processors"));
  const a = useAction();
  const [links, setLinks] = useState<any[] | null>(null);
  const [due, setDue] = useState("");
  return (
    <>
      <h2>Data Processors</h2>
      <Err msg={a.error || v.error} />
      <div className="card"><Table rows={v.data} cols={[["Processor", (x: any) => x.legal_name], ["Status", (x: any) => <Badge v={x.status} />],
        ["Risk", (x: any) => <Badge v={x.risk_score >= 70 ? `high ${x.risk_score}` : x.risk_score >= 40 ? `medium ${x.risk_score}` : `low ${x.risk_score}`} />],
        ["Locations", (x: any) => x.processing_locations.join(", ")], ["DPA expires", (x: any) => fmtDate(x.dpa_expires_on)],
        ["Overdue attestations", (x: any) => x.overdue_attestations || "—"]]} /></div>
      <div className="card">
        <h3>Start an attestation campaign</h3>
        <form className="row" onSubmit={(e) => { e.preventDefault(); a.run(() => api.post("/v1/attestations/campaigns", { campaign: `attestation-${due}`, due_on: due })).then((r) => r && setLinks(r.links)); }}>
          <input aria-label="Attestations due on" type="date" required value={due} onChange={(e) => setDue(e.target.value)} style={{ width: 200 }} /><button disabled={a.busy}>Create links</button>
        </form>
        {links && <><p>Send each processor its single-use link:</p><Table rows={links} cols={[["Processor", (l: any) => l.processor], ["Link", (l: any) => <span className="mono">{l.url}</span>]]} /></>}
      </div>
    </>
  );
}

// ------------------------------------------------------------------ audit
export function AuditPage() {
  const [action, setAction] = useState("");
  const ev = useLoad(() => api.get(`/v1/audit/events${qs({ action: action ? `${action}*` : "", limit: 200 })}`), [action]);
  const ver = useLoad(() => api.get("/v1/audit/verify"));
  const a = useAction();
  return (
    <>
      <h2>Audit log and evidence export</h2>
      <Err msg={a.error || ev.error} />
      <div className="card">
        {ver.data && <p>Hash chain: <Badge v={ver.data.valid ? "valid" : `broken at ${ver.data.broken_at}`} /> {ver.data.events_checked} events checked. Latest signed checkpoint: {ver.data.recent_checkpoints?.[0]?.to_seq ?? "none yet"}.</p>}
        <div className="row">
          <button onClick={() => a.run(async () => download("dpdp-audit-bundle.json", JSON.stringify(await api.get("/v1/audit/export"), null, 2)))}>Export audit bundle (JSON)</button>
          <button className="secondary" onClick={() => a.run(async () => download("dpdp-audit-bundle.pdf", await api.get("/v1/audit/export?fmt=pdf") as Blob))}>Export PDF</button>
        </div>
      </div>
      <div className="card">
        <div className="row"><input aria-label="Filter by action prefix, e.g. consent. or breach." placeholder="Filter by action prefix, e.g. consent. or breach." value={action} onChange={(e) => setAction(e.target.value)} style={{ maxWidth: 360 }} /></div>
        <Table rows={ev.data} cols={[["#", (e: any) => e.seq], ["When", (e: any) => fmt(e.occurred_at)], ["Actor", (e: any) => <span className="mono">{e.actor_id}</span>],
          ["Action", (e: any) => e.action], ["Resource", (e: any) => <span className="mono">{e.resource}</span>], ["Outcome", (e: any) => <Badge v={e.outcome === "success" ? "done" : e.outcome} />]]} />
      </div>
    </>
  );
}

// ------------------------------------------------------------------ governance: algorithms, fairness, SDF audit cycle, free-text scanner
export function Governance() {
  const algos = useLoad(() => api.get("/v1/algorithms"));
  const cycles = useLoad(() => api.get("/v1/sdf/audit-cycles"));
  const a = useAction();
  const [text, setText] = useState("");
  const [scan, setScan] = useState<any>(null);
  const [prep, setPrep] = useState<any>(null);
  return (
    <>
      <h2>Governance and SDF obligations</h2>
      <Err msg={a.error || algos.error} />
      <div className="card"><h3>Algorithm register and fairness tests</h3>
        <Table rows={algos.data} empty="No algorithms registered (POST /v1/algorithms)." cols={[["Algorithm", (x: any) => x.name], ["Owner", (x: any) => x.owner],
          ["Last assessed", (x: any) => fmt(x.last_assessed_at)],
          ["Latest fairness test", (x: any) => x.last_fairness_test ? <><Badge v={x.last_fairness_test.passed ? "passed" : "failed"} /> {x.last_fairness_test.protected_attribute} · {fmt(x.last_fairness_test.run_at)}</> : "never"]]} />
        <p className="muted">Run tests with <span className="mono">scripts/fairness_check.py</span>: it aggregates predictions per group on your side and sends only counts.</p>
      </div>
      <div className="card"><h3>Annual DPIA and audit cycle</h3>
        <Table rows={cycles.data} empty="Not a Significant Data Fiduciary, or no cycle yet." cols={[["Period", (c: any) => `${c.period_start} to ${c.period_end}`], ["Due", (c: any) => c.due_on],
          ["Status", (c: any) => <Badge v={c.status} />], ["Auditor", (c: any) => c.auditor ?? "—"], ["Evidence", (c: any) => c.export_sha256 ? <span className="mono">{c.export_sha256.slice(0, 16)}…</span> : "—"],
          ["", (c: any) => <div className="row">
            {c.status !== "completed" && <button disabled={a.busy} onClick={() => a.run(() => api.post(`/v1/sdf/audit-cycles/${c.cycle_id}/prepare`)).then((r) => { setPrep(r); cycles.reload(); })}>Prepare evidence</button>}
            {c.status === "evidence_ready" && <button className="secondary" disabled={a.busy} onClick={() => { const auditor = prompt("Independent data auditor"); const report_ref = auditor && prompt("Auditor report reference"); if (auditor && report_ref) a.run(() => api.post(`/v1/sdf/audit-cycles/${c.cycle_id}/complete`, { auditor, report_ref })).then(cycles.reload); }}>Complete (DPO)</button>}
          </div>]]} />
        {prep && <p>Evidence sealed: <span className="mono">{prep.evidence.sha256.slice(0, 24)}…</span>. Annual DPIA questions still open: {prep.dpia.unanswered.join(", ") || "none"}.</p>}
      </div>
      <div className="card"><h3>Free-text personal data scanner</h3>
        <p className="muted">Paste a ticket, note or chat log to see the personal data in it and get a redacted copy. Nothing is stored.</p>
        <textarea aria-label="Text to scan" rows={4} value={text} onChange={(e) => setText(e.target.value)} />
        <div className="row" style={{ marginTop: 8 }}><button disabled={a.busy || !text} onClick={() => a.run(() => api.post("/v1/inventory/classify-text", { text, redact: true })).then(setScan)}>Scan</button></div>
        {scan && <><p>Found: {scan.types.join(", ") || "nothing"}</p><pre className="mono" style={{ whiteSpace: "pre-wrap" }}>{scan.redacted}</pre></>}
      </div>
    </>
  );
}

// ------------------------------------------------------------------ API keys
export function ApiKeys() {
  const keys = useLoad(() => api.get("/v1/admin/api-clients"));
  const a = useAction();
  const [f, setF] = useState({ name: "", scopes: "consent:verify", expires_in_days: "365" });
  const [shown, setShown] = useState<any>(null);
  const reveal = (r: any) => { if (r) { setShown(r); keys.reload(); } };
  return (
    <>
      <h2>API keys</h2>
      <Err msg={a.error || keys.error} />
      {shown && <div className="card"><p><strong>Copy this key now. It is not shown again.</strong></p><p className="mono">{shown.api_key}</p>
        {shown.old_key_valid_until && <p className="muted">The old key keeps working until {fmt(shown.old_key_valid_until)}.</p>}
        <button className="secondary" onClick={() => setShown(null)}>Done</button></div>}
      <div className="card"><Table rows={keys.data} cols={[["Name", (k: any) => k.name], ["Scopes", (k: any) => <span className="mono">{k.scopes.join(" ")}</span>],
        ["State", (k: any) => <Badge v={k.state === "active" ? "active" : k.state} />], ["Expires", (k: any) => fmt(k.expires_at)], ["Last used", (k: any) => fmt(k.last_used_at)],
        ["", (k: any) => (k.state === "active" || k.state === "expiring") && <div className="row">
          <button className="secondary" disabled={a.busy} onClick={() => a.run(() => api.post(`/v1/admin/api-clients/${k.client_id}/rotate`, { grace_hours: 24 })).then(reveal)}>Rotate</button>
          <button className="danger" disabled={a.busy} onClick={() => confirm(`Revoke ${k.name}? Apps using it stop working.`) && a.run(() => api.post(`/v1/admin/api-clients/${k.client_id}/revoke`)).then(keys.reload)}>Revoke</button></div>]]} /></div>
      <div className="card"><h3>New key</h3>
        <form className="row" onSubmit={(e) => { e.preventDefault(); a.run(() => api.post("/v1/admin/api-clients", { name: f.name, scopes: f.scopes.split(/[ ,]+/).filter(Boolean), expires_in_days: Number(f.expires_in_days) || null })).then(reveal); }}>
          <input aria-label="Name, e.g. checkout-service" placeholder="Name, e.g. checkout-service" value={f.name} onChange={(e) => setF({ ...f, name: e.target.value })} required style={{ flex: 1 }} />
          <input aria-label="Scopes" placeholder="Scopes" value={f.scopes} onChange={(e) => setF({ ...f, scopes: e.target.value })} style={{ flex: 2 }} />
          <input aria-label="Days until it expires" type="number" min={1} title="Days until it expires" value={f.expires_in_days} onChange={(e) => setF({ ...f, expires_in_days: e.target.value })} style={{ width: 100 }} />
          <button disabled={a.busy}>Create</button>
        </form></div>
    </>
  );
}

// ------------------------------------------------------------------ laws
export function Laws() {
  const cur = useLoad(() => api.get("/v1/admin/regimes"));
  const all = useLoad(() => api.get("/v1/regimes"));
  const [open, setOpen] = useState<string | null>(null);
  const pack = useLoad(() => (open ? api.get(`/v1/regimes/${open}`) : Promise.resolve(null)), [open]);
  const a = useAction();
  const enabled: string[] = cur.data?.regimes || [];
  const toggle = (code: string) => {
    const next = enabled.includes(code) ? enabled.filter((c) => c !== code) : [...enabled, code];
    if (next.length) a.run(() => api.put("/v1/admin/regimes", { regimes: next })).then(cur.reload);
  };
  const makeDefault = (code: string) => a.run(() => api.put("/v1/admin/regimes", { regimes: [code, ...enabled.filter((c) => c !== code)] })).then(cur.reload);
  const dur = (d: any) => !d ? "—" : d.setting ? "configured (DPDP_DSAR_SLA_DAYS)" + (d.cap_days ? `, max ${d.cap_days} days` : "")
    : d.months ? `${d.months} month${d.months > 1 ? "s" : ""}` : d.business_days ? `${d.business_days} business days` : d.days ? `${d.days} days` : d.hours ? `${d.hours} hours` : (d.rule || "").replace(/_/g, " ");
  return (
    <>
      <h2>Laws that apply</h2>
      <p className="muted">Each law is a rule pack: rights and deadlines, legal bases, breach duties and notice checklists. The first enabled law is the default for new requests. Packs show when they were last checked against official sources; have counsel confirm them for your organisation.</p>
      <Err msg={a.error || cur.error || all.error} />
      <div className="card"><Table rows={all.data} cols={[
        ["On", (p: any) => <input type="checkbox" aria-label={`Apply ${p.name}`} style={{ width: "auto" }} checked={enabled.includes(p.code)} disabled={a.busy} onChange={() => toggle(p.code)} />],
        ["Law", (p: any) => <a href="#" onClick={(e) => { e.preventDefault(); setOpen(p.code); }}>{p.name}</a>], ["Where", (p: any) => p.jurisdiction],
        ["Checked", (p: any) => p.reviewed],
        ["", (p: any) => enabled[0] === p.code ? <Badge v="active" label="default" /> : enabled.includes(p.code) && <button className="secondary" disabled={a.busy} onClick={() => makeDefault(p.code)}>Make default</button>]]} /></div>
      {pack.data && <div className="card">
        <h3>{pack.data.name}</h3>
        <p className="muted">Regulator: {pack.data.regulator}. Legal bases: {pack.data.lawful_bases.join(", ")}.{pack.data.honours_gpc ? " Honours Global Privacy Control." : ""}{pack.data.pause_for_clarification ? " The clock can pause while waiting for information." : ""}</p>
        {pack.data.child_age_note && <p className="muted">{pack.data.child_age_note}</p>}
        {pack.data.kind === "security" && <>
          <h3>Controls</h3>
          <Table rows={pack.data.controls} cols={[["Control", (c: any) => c.label], ["Reference", (c: any) => c.ref],
            ["How often", (c: any) => c.every_months ? `every ${c.every_months} months${c.periodicity === "recommended" ? " (suggested)" : ""}` : "on every change"]]} />
          {pack.data.notes && <p className="muted">{pack.data.notes}</p>}
        </>}
        {pack.data.kind !== "security" && <h3>Rights and deadlines</h3>}
        {pack.data.kind !== "security" && <Table rows={Object.entries(pack.data.rights).map(([k, v]: any) => ({ k, ...v }))} cols={[["Right", (r: any) => r.label], ["Reference", (r: any) => r.ref],
          ["Deadline", (r: any) => dur(r.deadline)], ["Extension", (r: any) => (r.extension ? `+${dur(r.extension)}` : "—")], ["Acknowledge within", (r: any) => dur(r.ack)]]} />}
        <h3>Breach duties</h3>
        <Table rows={pack.data.breach} cols={[["Duty", (b: any) => b.label], ["Reference", (b: any) => b.ref], ["Due", (b: any) => dur(b.due) + (b.due.from && b.due.from !== "aware_at" ? ` after ${b.due.from.replace(/_/g, " ")}` : "")]]} />
        {pack.data.notice_elements.length > 0 && <h3>Notice checklist</h3>}
        <ul>{pack.data.notice_elements.map((n: any) => <li key={n.id}>{n.text} <span className="muted">({n.ref})</span></li>)}</ul>
        <p className="muted">Sources: {pack.data.sources.map((s: string, i: number) => s.startsWith("http") ? <a key={i} href={s} target="_blank" rel="noreferrer">{s} </a> : <span key={i}>{s}. </span>)}</p>
      </div>}
    </>
  );
}

// ------------------------------------------------------------------ cyber security (CERT-In, protected systems)
const ROLES: [string, string][] = [["cert_in_poc", "CERT-In point of contact"], ["ciso", "CISO"], ["issc_chair", "ISSC chair"], ["it_head", "IT head"],
  ["financial_advisor", "Financial Advisor"], ["nciipc_rep", "NCIIPC representative"], ["issc_member", "Other ISSC member"]];

export function Security() {
  const c = useLoad(() => api.get("/v1/security/compliance"));
  const systems = useLoad(() => api.get("/v1/security/protected-systems"));
  const a = useAction();
  const [contact, setContact] = useState({ role: "cert_in_poc", name: "", designation: "", email: "", phone: "" });
  const [sys, setSys] = useState({ code: "", name: "", notification_ref: "", sector: "" });
  const [act, setAct] = useState({ activity: "", system_code: "", performed_at: new Date().toISOString().slice(0, 10), summary: "", outcome: "ok", evidence_ref: "" });
  const [open, setOpen] = useState<string | null>(null);
  const people = useLoad(() => (open ? api.get(`/v1/security/protected-systems/${open}/personnel`) : Promise.resolve(null)), [open]);
  const [grant, setGrant] = useState({ person: "", role: "", access_level: "" });
  const reload = () => { c.reload(); systems.reload(); people.reload(); };
  if (c.data && c.data.enabled.length === 0) return <><h2>Cyber security</h2><div className="card"><p>Turn on the CERT-In or protected-system rules on the <Link to="/console/laws">Laws page</Link> first.</p></div></>;
  const controls = (c.data?.packs || []).flatMap((p: any) => p.controls.map((x: any) => ({ ...x, regime: p.regime })));
  const activities = Array.from(new Set(controls.map((x: any) => x.activity))) as string[];
  const hasProtected = c.data?.enabled.includes("it_act_70");
  return (
    <>
      <h2>Cyber security: CERT-In and protected systems</h2>
      <Err msg={a.error || c.error} />
      <div className="grid">
        {(c.data?.packs || []).map((p: any) => <div className="stat" key={p.regime}><div className="v">{p.gaps}</div><div className="l">Gaps · {p.regime === "cert_in" ? "CERT-In" : "Protected systems"}</div></div>)}
        {c.data?.log_retention_days && <div className="stat"><div className="v">{c.data.log_retention_days} days</div><div className="l">Minimum log retention</div></div>}
        {hasProtected && <div className="stat"><div className="v">{c.data?.personnel_reviews_overdue ?? 0}</div><div className="l">Access grants past yearly review</div></div>}
      </div>
      <div className="card" style={{ marginTop: 16 }}>
        <h3>People the rules require</h3>
        <Table rows={(c.data?.packs || []).flatMap((p: any) => p.contacts)} cols={[["Role", (r: any) => r.label], ["Reference", (r: any) => r.ref],
          ["Holder", (r: any) => r.holder ? `${r.holder.name}${r.holder.designation ? `, ${r.holder.designation}` : ""}` : <Badge v="missing" />]]} />
        <form className="row" onSubmit={(e) => { e.preventDefault(); a.run(() => api.post("/v1/security/contacts", contact)).then(() => { setContact({ ...contact, name: "", designation: "", email: "", phone: "" }); reload(); }); }}>
          <select aria-label="Role" value={contact.role} onChange={(e) => setContact({ ...contact, role: e.target.value })} style={{ flex: 1 }}>{ROLES.map(([v, l]) => <option key={v} value={v}>{l}</option>)}</select>
          <input aria-label="Name" placeholder="Name" required value={contact.name} onChange={(e) => setContact({ ...contact, name: e.target.value })} style={{ flex: 1 }} />
          <input aria-label="Designation" placeholder="Designation" value={contact.designation} onChange={(e) => setContact({ ...contact, designation: e.target.value })} style={{ flex: 1 }} />
          <input aria-label="Email" placeholder="Email" value={contact.email} onChange={(e) => setContact({ ...contact, email: e.target.value })} style={{ flex: 1 }} />
          <input aria-label="Phone" placeholder="Phone" value={contact.phone} onChange={(e) => setContact({ ...contact, phone: e.target.value })} style={{ flex: 1 }} />
          <button disabled={a.busy}>Appoint</button>
        </form>
      </div>
      <div className="card">
        <h3>Controls</h3>
        <Table rows={controls} cols={[["Control", (x: any) => <>{x.label} <span className="muted">{x.ref}</span></>], ["System", (x: any) => x.system ?? "—"],
          ["Last done", (x: any) => fmtDate(x.last_done)], ["Next due", (x: any) => x.next_due ? fmtDate(x.next_due) : x.every_months ? "—" : "on change"],
          ["Status", (x: any) => <Badge v={x.status} label={x.status.replace("_", " ")} />]]} />
        {c.data?.enabled.includes("cert_in") && <p><button className="secondary" disabled={a.busy} onClick={() => a.run(() => api.post("/v1/security/ntp-check")).then(reload)}>Check clock against NIC/NPL time servers now</button></p>}
        <h3>Record evidence</h3>
        <form onSubmit={(e) => { e.preventDefault(); a.run(() => api.post("/v1/security/activities", { ...act, system_code: act.system_code || null, evidence_ref: act.evidence_ref || null, performed_at: new Date(act.performed_at).toISOString() })).then(() => { setAct({ ...act, summary: "", evidence_ref: "" }); reload(); }); }}>
          <div className="row">
            <Field label="What was done"><select required value={act.activity} onChange={(e) => setAct({ ...act, activity: e.target.value })}><option value="">Choose…</option>{activities.map((v) => <option key={v} value={v}>{v.replace(/_/g, " ")}</option>)}</select></Field>
            {hasProtected && <Field label="Protected system"><select value={act.system_code} onChange={(e) => setAct({ ...act, system_code: e.target.value })}><option value="">Organisation-wide</option>{(systems.data || []).map((s: any) => <option key={s.code} value={s.code}>{s.name}</option>)}</select></Field>}
            <Field label="Date"><input type="date" value={act.performed_at} onChange={(e) => setAct({ ...act, performed_at: e.target.value })} /></Field>
            <Field label="Outcome"><select value={act.outcome} onChange={(e) => setAct({ ...act, outcome: e.target.value })}><option value="ok">ok</option><option value="issues_found">issues found</option><option value="failed">failed</option></select></Field>
          </div>
          <div className="row">
            <Field label="Summary"><input required value={act.summary} onChange={(e) => setAct({ ...act, summary: e.target.value })} /></Field>
            <Field label="Where the report is kept"><input value={act.evidence_ref} onChange={(e) => setAct({ ...act, evidence_ref: e.target.value })} /></Field>
          </div>
          <button disabled={a.busy}>Record</button>
        </form>
      </div>
      {hasProtected && <div className="card">
        <h3>Protected systems</h3>
        <Table rows={systems.data} empty="No protected systems recorded." cols={[["Code", (s: any) => <a href="#" onClick={(e) => { e.preventDefault(); setOpen(s.code); }}>{s.code}</a>], ["Name", (s: any) => s.name],
          ["Notification", (s: any) => s.notification_ref], ["Sector", (s: any) => s.sector ?? "—"], ["Authorised people", (s: any) => s.authorised]]} />
        <form className="row" onSubmit={(e) => { e.preventDefault(); a.run(() => api.post("/v1/security/protected-systems", { ...sys, sector: sys.sector || null })).then(() => { setSys({ code: "", name: "", notification_ref: "", sector: "" }); reload(); }); }}>
          <input aria-label="code, e.g. core-banking" placeholder="code, e.g. core-banking" required value={sys.code} onChange={(e) => setSys({ ...sys, code: e.target.value })} style={{ flex: 1 }} />
          <input aria-label="Name" placeholder="Name" required value={sys.name} onChange={(e) => setSys({ ...sys, name: e.target.value })} style={{ flex: 1 }} />
          <input aria-label="Gazette notification under s.70(1)" placeholder="Gazette notification under s.70(1)" required value={sys.notification_ref} onChange={(e) => setSys({ ...sys, notification_ref: e.target.value })} style={{ flex: 2 }} />
          <input aria-label="Sector" placeholder="Sector" value={sys.sector} onChange={(e) => setSys({ ...sys, sector: e.target.value })} style={{ flex: 1 }} />
          <button disabled={a.busy}>Add</button>
        </form>
        {open && <>
          <h3>Authorised personnel: {open}</h3>
          <Table rows={people.data} empty="Nobody authorised yet." cols={[["Person", (p: any) => p.person], ["Role", (p: any) => p.role], ["Access", (p: any) => p.access_level],
            ["Last reviewed", (p: any) => <>{fmtDate(p.last_reviewed_at)} {p.review_overdue && <Badge v="overdue" />}</>],
            ["", (p: any) => <button className="danger" disabled={a.busy} onClick={() => confirm(`Revoke ${p.person}'s access?`) && a.run(() => api.post(`/v1/security/protected-systems/${open}/personnel/${p.grant_id}/revoke`)).then(reload)}>Revoke</button>]]} />
          <div className="row">
            <button className="secondary" disabled={a.busy || !people.data?.length} onClick={() => { const summary = prompt("Summary of this yearly review (everyone listed is kept; revoke anyone first)"); if (summary) a.run(() => api.post(`/v1/security/protected-systems/${open}/personnel-review`, { keep: (people.data || []).map((p: any) => p.grant_id), summary })).then(reload); }}>Record yearly review</button>
          </div>
          <form className="row" onSubmit={(e) => { e.preventDefault(); a.run(() => api.post(`/v1/security/protected-systems/${open}/personnel`, grant)).then(() => { setGrant({ person: "", role: "", access_level: "" }); reload(); }); }}>
            <input aria-label="Person" placeholder="Person" required value={grant.person} onChange={(e) => setGrant({ ...grant, person: e.target.value })} style={{ flex: 1 }} />
            <input aria-label="Role" placeholder="Role" required value={grant.role} onChange={(e) => setGrant({ ...grant, role: e.target.value })} style={{ flex: 1 }} />
            <input aria-label="Access level" placeholder="Access level" required value={grant.access_level} onChange={(e) => setGrant({ ...grant, access_level: e.target.value })} style={{ flex: 1 }} />
            <button disabled={a.busy}>Authorise</button>
          </form>
        </>}
      </div>}
    </>
  );
}

// ------------------------------------------------------------------ compliance overview
const KIND: Record<string, string> = { rights_request: "Rights request", breach_duty: "Breach notification", security_control: "Security control" };

function Score({ v, label }: { v: number; label: string }) {
  const tone = v >= 90 ? "var(--good)" : v >= 70 ? "var(--warn)" : "var(--bad)";
  return (
    <div className="score">
      <div className="v" style={{ color: tone }}>{v}%</div>
      <div className="meter" role="meter" aria-valuemin={0} aria-valuemax={100} aria-valuenow={v} aria-label={label}>
        <span style={{ width: `${v}%`, background: tone }} />
      </div>
    </div>
  );
}

export function Overview() {
  const o = useLoad(() => api.get("/v1/compliance/overview"));
  const x = o.data;
  const lawName = (code: string) => x?.laws.find((l: any) => l.regime === code)?.regime.replace("_", " ").toUpperCase() ?? code;
  const dueRows = (rows: any[]) => <Table rows={rows} empty="Nothing in the next 14 days." cols={[
    ["Due", (u: any) => <span style={{ color: u.overdue ? "var(--bad)" : undefined }}>{fmt(u.due_at)}</span>], ["Law", (u: any) => lawName(u.regime)],
    ["What", (u: any) => KIND[u.kind] ?? u.kind], ["", (u: any) => <Link to={u.link}>{u.title}</Link>]]} />;
  return (
    <>
      <h1 className="page-title">Compliance overview</h1>
      <Err msg={o.error} />
      {!x && !o.error && <p className="muted">Loading…</p>}
      {x && <>
        <p className="muted">Each score is the share of checks that pass for that law. Every failing check is listed with a link to fix it. Updated {fmt(x.generated_at)}.</p>
        <div className="grid">
          <div className="stat"><Score v={x.overall} label="Overall compliance score" /><div className="l">Overall, {x.laws.length} {x.laws.length === 1 ? "law" : "laws"}</div></div>
          <div className="stat"><div className="v" style={{ color: x.overdue.length ? "var(--bad)" : undefined }}>{x.overdue.length}</div><div className="l">Overdue now</div></div>
          <div className="stat"><div className="v">{x.upcoming.length}</div><div className="l">Due in the next 14 days</div></div>
        </div>
        <h2>By law</h2>
        <div className="grid laws">
          {x.laws.map((l: any) => (
            <section className="card" key={l.regime} aria-labelledby={`law-${l.regime}`}>
              <h3 id={`law-${l.regime}`}>{l.name}</h3>
              <Score v={l.score} label={`${l.regime} compliance score`} />
              <p className="muted">{l.passed} of {l.total} checks pass · pack checked {l.reviewed}</p>
              {l.failing.length > 0 ? <ul className="fails">{l.failing.map((c: any) => <li key={c.id}>
                {c.link ? <Link to={c.link}>{c.label}</Link> : c.label}{c.detail && <span className="muted"> ({c.detail})</span>}</li>)}</ul>
                : <p>All checks pass.</p>}
              <details><summary>All checks</summary><ul>{l.checks.map((c: any) => <li key={c.id}><Badge v={c.ok ? "passed" : "failed"} /> {c.label}</li>)}</ul></details>
            </section>))}
        </div>
        {x.overdue.length > 0 && <div className="card"><h2>Overdue</h2>{dueRows(x.overdue)}</div>}
        <div className="card"><h2>Coming up (14 days)</h2>{dueRows(x.upcoming)}</div>
        <div className="card">
          <h2>Rights requests by month</h2>
          <Table rows={x.requests_trend} cols={[["Month", (t: any) => t.month], ["Received", (t: any) => t.received], ["Closed", (t: any) => t.closed],
            ["Closed on time", (t: any) => t.closed ? `${t.on_time} (${Math.round(100 * t.on_time / t.closed)}%)` : "—"]]} />
        </div>
      </>}
    </>
  );
}
