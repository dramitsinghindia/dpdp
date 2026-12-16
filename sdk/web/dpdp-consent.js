/**
 * <dpdp-consent> web component: renders a purpose-itemised notice (Rule 3) from the platform's public
 * notice endpoint, with one unchecked box per optional purpose, and hands the decisions to your backend.
 * Your backend (which holds the API key) calls POST /v1/consent with them. No third-party requests, no
 * cookies, no tracking. Fonts: ship Noto families locally for Indic scripts.
 *
 * <dpdp-consent base="https://privacy.example.in" tenant="acme" notice="web_signup" locale="ta-IN"></dpdp-consent>
 * el.addEventListener('dpdp-consent', e => fetch('/my-backend/consent', {method:'POST', body: JSON.stringify(e.detail)}))
 */
class DpdpConsent extends HTMLElement {
  async connectedCallback() {
    const base = this.getAttribute("base"), tenant = this.getAttribute("tenant");
    const code = this.getAttribute("notice"), locale = this.getAttribute("locale") || "en-IN";
    const res = await fetch(`${base}/v1/public/${encodeURIComponent(tenant)}/notices/${encodeURIComponent(code)}?locale=${encodeURIComponent(locale)}`);
    if (!res.ok) { this.textContent = "Privacy notice unavailable"; return; }
    this.notice = await res.json();
    this.render();
  }

  render() {
    const n = this.notice, root = this.attachShadow({ mode: "open" });
    const esc = (s) => String(s).replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
    root.innerHTML = `
      <style>
        :host { display:block; font: 14px/1.5 system-ui, "Noto Sans", sans-serif; }
        fieldset { border:1px solid #ccc; border-radius:8px; padding:12px; margin:0 0 8px }
        legend { font-weight:600 } small { color:#555 } button { padding:8px 16px }
      </style>
      <form dir="${n.direction}" lang="${esc(n.locale)}">
        <p><strong>${esc(n.data_fiduciary)}</strong></p>
        ${n.items.map((it) => `
          <fieldset>
            <legend>${esc(it.title)}</legend>
            <p>${esc(it.description)}</p>
            <small>Data: ${it.data_items.map(esc).join(", ")} &middot; Enables: ${esc(it.services_enabled)}</small><br>
            <label><input type="checkbox" name="${esc(it.purpose)}" ${it.essential ? "checked disabled" : ""}>
              ${it.essential ? "Required for this service" : "I agree"}</label>
          </fieldset>`).join("")}
        <p><small>You can withdraw consent at any time as easily as you gave it. Contact:
          ${esc(n.dpo_contact.email || "")}. You may complain to the Data Protection Board of India.</small></p>
        <button type="submit">Continue</button>
      </form>`;
    root.querySelector("form").addEventListener("submit", (e) => {
      e.preventDefault();
      const decisions = n.items.map((it) => ({
        purpose: it.purpose,
        status: it.essential || root.querySelector(`input[name="${it.purpose}"]`).checked ? "granted" : "denied",
      }));
      this.dispatchEvent(new CustomEvent("dpdp-consent", { bubbles: true, detail: {
        notice: { code: n.notice_code, version: n.version, content_hash: n.content_hash },
        locale: n.locale, captured_via: "web_sdk", occurred_at: new Date().toISOString(), decisions } }));
    });
  }
}
customElements.define("dpdp-consent", DpdpConsent);
