import { useState } from "react";
import { useParams } from "react-router-dom";
import { api } from "../api";
import { Err, Field, fmtDate, useAction, useLoad } from "../ui";

export default function Attestation() {
  const { token = "" } = useParams();
  const form = useLoad(() => api.get(`/v1/vendor-portal/attestations/${token}`, null), [token]);
  const [answers, setAnswers] = useState<Record<string, boolean>>({});
  const [who, setWho] = useState({ signed_by_name: "", signed_by_email: "", comments: "" });
  const [done, setDone] = useState<any>(null);
  const a = useAction();
  if (done) return <div className="portal"><div className="card"><h2>Thank you</h2><p>Your attestation was submitted.</p>
    {done.failed_controls.length > 0 && <p>Controls marked "No": {done.failed_controls.join(", ")}. The data fiduciary may contact you about these.</p>}</div></div>;
  if (!form.data) return <div className="portal"><Err msg={form.error} />{!form.error && "Loading…"}</div>;
  const f = form.data;
  return (
    <div className="portal">
      <div className="card">
        <h2>Processor attestation: {f.campaign}</h2>
        <p>{f.fiduciary} asks <strong>{f.processor}</strong> to confirm these safeguards by {fmtDate(f.due_on)}.</p>
        <Err msg={a.error} />
        <form onSubmit={async (e) => { e.preventDefault(); const r = await a.run(() => api.post(`/v1/vendor-portal/attestations/${token}`, { answers, ...who }, null)); if (r) setDone(r); }}>
          {f.questions.map((q: any) => (
            <div className="purpose" key={q.id}>
              <div>{q.text}</div>
              <div className="row">
                <label className="row"><input type="radio" name={q.id} style={{ width: "auto" }} required onChange={() => setAnswers({ ...answers, [q.id]: true })} /> Yes</label>
                <label className="row"><input type="radio" name={q.id} style={{ width: "auto" }} onChange={() => setAnswers({ ...answers, [q.id]: false })} /> No</label>
              </div>
            </div>
          ))}
          <Field label="Your name"><input required value={who.signed_by_name} onChange={(e) => setWho({ ...who, signed_by_name: e.target.value })} /></Field>
          <Field label="Your work email"><input required type="email" value={who.signed_by_email} onChange={(e) => setWho({ ...who, signed_by_email: e.target.value })} /></Field>
          <Field label="Comments"><textarea rows={3} value={who.comments} onChange={(e) => setWho({ ...who, comments: e.target.value })} /></Field>
          <button disabled={a.busy}>Submit attestation</button>
        </form>
      </div>
    </div>
  );
}
