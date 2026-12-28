"use client";

import { useCallback, useEffect, useState } from "react";
import { apiJson } from "../lib/session";
import CompanyPanel from "./CompanyPanel";
import s from "./Business.module.css";

function KeyPanel({ hint, reload }) {
  const [secret, setSecret] = useState("");
  const [copied, setCopied] = useState(false);
  useEffect(() => {
    if (secret && (!hint || !secret.endsWith(hint))) {
      setSecret(""); setCopied(false);
    }
  }, [secret, hint]);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  async function change(revoke) {
    if (hint && !confirm("This will disable the previous key and its unfinished checkouts. Continue?")) return;
    setBusy(true); setError(""); setSecret(""); setCopied(false);
    try {
      const result = await apiJson("/api/org/integration-key", { method: revoke ? "DELETE" : "POST" });
      await reload();
      setSecret(result.key || "");
    } catch (e) { setError(e.message); }
    finally { setBusy(false); }
  }
  return <section className={s.panel}>
    <div className={s.bar}><h2>Fieldnote integration</h2><span>{hint ? "Active · …" + hint : "No active key"}</span></div>
    <p>Start with <code>python demo/run_all.py --company-shop</code>. Add <code>--key-window</code> for a masked paste box.
      Once the prompt opens, copy your key and paste it there. Keep it out of chat and Git.</p>
    {hint && !secret && <p>Use your saved key. If you lost it, rotate once to replace it.</p>}
    <div className="btnrow">
      <button className={s.action} disabled={busy} onClick={() => change(false)}>{hint ? "Rotate key" : "Generate key"}</button>
      {hint && <button className="danger" disabled={busy} onClick={() => change(true)}>Revoke key</button>}
    </div>
    {secret && <div className={s.secret}>
      <label>Save this key now. It is shown once.
        <input type="password" autoComplete="off" readOnly value={secret} />
      </label>
      <div className="btnrow">
        <button className="secondary" onClick={async () => {
          setCopied(false);
          try { await navigator.clipboard.writeText(secret); setError(""); setCopied(true); }
          catch { setError("Copy failed. Allow clipboard access for localhost and press Copy key again."); }
        }}>Copy key</button>
        <button className="secondary" onClick={() => { setSecret(""); setCopied(false); setError(""); }}>Dismiss</button>
      </div>
      {copied && <p role="status">Key copied. Paste it into the Fieldnote prompt now.</p>}
    </div>}
    {error && <p role="alert" className="err">{error}</p>}
  </section>;
}

export default function BusinessPanel({ demo }) {
  const [application, setApplication] = useState(undefined);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const load = useCallback(async () => {
    try { setApplication((await apiJson("/api/org/application")).application); setError(""); }
    catch (e) { setError(e.message); }
  }, []);
  useEffect(() => {
    if (demo) return;
    load();
    const timer = setInterval(load, 6000);
    return () => clearInterval(timer);
  }, [demo, load]);
  const [problem, setProblem] = useState("");
  async function submit(e) {
    e.preventDefault();
    const body = JSON.stringify(Object.fromEntries(new FormData(e.currentTarget)));
    setBusy(true); setProblem("");
    try {
      await apiJson("/api/org/application", { method: "POST", body });
      await load();
    } catch (e) { setProblem(e.message); }
    finally { setBusy(false); }
  }
  if (demo) return <CompanyPanel demo />;
  const state = application?.status;
  return <>
    {error && <p role="alert" className="err">{error}</p>}
    {application === undefined ? <p>Loading company status…</p> : <section className={s.panel}>
      <div className={s.bar}>
        <h2>{application?.business || "Apply for company review"}</h2>
        {state && <span className={s[state]}>{state}</span>}
      </div>
      {application && <p>Reference {application.reference} · {application.purpose}</p>}
      {application?.note && <p>Administrator note — {application.note}</p>}
      {state === "pending" && <p>Awaiting review. Requests and integration keys will be available after approval.</p>}
      {state === "suspended" && <p>Requests, data collection and integration keys are disabled.</p>}
      {(!state || state === "rejected") && <form onSubmit={submit}>
        <p>Use fictional business details. The administrator checks this application manually.</p>
        <div className="grid2">
          <label>Business name
            <input name="business" required minLength={3} maxLength={80} defaultValue={application?.business}
              placeholder="Fieldnote Delivery" />
          </label>
          <label>Business reference
            <input name="reference" required pattern="[A-Za-z0-9\-]{4,40}" defaultValue={application?.reference}
              placeholder="DEMO-4510" title="4–40 letters, numbers or hyphens" />
          </label>
        </div>
        <label>How will you use personal data?
          <textarea name="purpose" required minLength={10} maxLength={300} defaultValue={application?.purpose}
            placeholder="We need a delivery address to ship an order." />
        </label>
        <button className={s.action} disabled={busy}>{busy ? "Sending…" : "Submit for review"}</button>
        {problem && <p role="alert" className="err">{problem}</p>}
      </form>}
    </section>}
    {state === "verified" && <>
      <KeyPanel hint={application.keyHint} reload={load} />
      <CompanyPanel demo={false} />
    </>}
  </>;
}
