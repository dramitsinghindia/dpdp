import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import { BrowserRouter, Link, Route, Routes } from "react-router-dom";
import Console, { Callback } from "./console/Console";
import Portal from "./portal/Portal";
import Attestation from "./vendor/Attestation";
import "./styles.css";

function Home() {
  return (
    <div className="portal"><div className="card">
      <h2>DPDP Compliance Platform</h2>
      <p><Link to="/console">DPO console</Link> for privacy, security and audit teams.</p>
      <p className="muted">Data Principals use <span className="mono">/ui/portal/&lt;organisation&gt;</span>; processors receive attestation links.</p>
    </div></div>
  );
}

createRoot(document.getElementById("root")!).render(
  <StrictMode>
    <BrowserRouter basename="/ui">
      <Routes>
        <Route path="/" element={<Home />} />
        <Route path="/console/callback" element={<Callback />} />
        <Route path="/console/*" element={<Console />} />
        <Route path="/portal/:slug" element={<Portal />} />
        <Route path="/vendor/:token" element={<Attestation />} />
      </Routes>
    </BrowserRouter>
  </StrictMode>,
);
