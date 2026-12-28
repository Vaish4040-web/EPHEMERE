"use client";

import { useEffect, useState } from "react";
import { auth, bindAccount } from "../../lib/account";
import { apiJson } from "../../lib/session";
import { approveRequest, denyRequest } from "../../lib/requests";
import { listFiles } from "../../lib/vault";
import { getOwnerKeys } from "../../lib/keys";
import { toB64 } from "../../lib/bytes";
import { sharingFiles, fileTitle } from "../../lib/profile.mjs";
import s from "./page.module.css";

const SHOP = "http://127.0.0.1:3100/";
const KEY = "fieldnote.checkout";
const call = (step, ticket) => apiJson("/api/checkout/" + step, {
  method: "POST", body: JSON.stringify({ ticket }),
});

export default function Consent() {
  const [view, setView] = useState(null);
  const [files, setFiles] = useState([]);
  const [asset, setAsset] = useState("");
  const [message, setMessage] = useState("");
  const [busy, setBusy] = useState(false);
  const [example, setExample] = useState("");
  const [loadingFiles, setLoadingFiles] = useState(true);

  useEffect(() => {
    let live = true;
    async function load() {
      const incoming = location.hash.slice(1);
      if (incoming) {
        history.replaceState(null, "", "/consent");
        sessionStorage.setItem(KEY, incoming);
      }
      const ticket = sessionStorage.getItem(KEY);
      if (!ticket || !/^[\w-]{43}$/.test(ticket)) throw new Error("Open checkout from Fieldnote first.");
      const { account } = await auth("me");
      if (!live) return;
      if (!account) return location.replace("/?resume=checkout");
      if (account.role !== "user") throw new Error("Sign out of the company portal and use a personal vault.");
      bindAccount(account);
      const terms = await call("preview", ticket);
      if (!live) return;
      setView({ ticket, account, terms });
      const [{ owner }, all] = await Promise.all([getOwnerKeys(), listFiles()]);
      if (!live) return;
      const mine = sharingFiles(all, toB64(owner.pk.toCompressedBytes()));
      setFiles(mine); setLoadingFiles(false);
      setAsset(mine[0]?.assetId || "");
    }
    load().catch(e => { if (live) setMessage(e.message); });
    return () => { live = false; };
  }, []);

  async function decide(yes) {
    setMessage(""); setBusy(true);
    try {
      const { ticket } = view;
      const request = await call("request", ticket);
      if (request.status === "pending") {
        if (yes && request.needsAgeProof !== view.terms.needsAgeProof) {
          throw new Error("The terms changed. Restart checkout.");
        }
        if (yes) await approveRequest(request, asset, example);
        else await denyRequest(request.requestId);
      } else if (request.status !== (yes ? "approved" : "denied")) {
        throw new Error("This decision changed. Review the request in your vault.");
      }
      const { receipt } = await call("finish", ticket);
      sessionStorage.removeItem(KEY);
      location.replace(SHOP + "return#" + ticket + "." + receipt);
    } catch (e) { setMessage(e.message); setBusy(false); }
  }

  return <section className={s.shell}>
    <header><a href="/vault">EPHEMERE</a><span>{view && "@" + view.account.name}</span></header>
    <article>
      <small>CHECKOUT PERMISSION</small>
      <h1>Share your address?</h1>
      {view ? <>
        {view.terms.verified && <p className="ok">Verified company · Reviewed by the local administrator</p>}
        <p><strong>{view.terms.org}</strong> wants your delivery address for a sample order.</p>
        <dl>
          <dt>Shared field</dt><dd>Address</dd>
          {view.terms.needsAgeProof && <><dt>Age check</dt><dd>18+ proof</dd></>}
          <dt>Purpose</dt><dd>Delivery</dd>
          <dt>Access window</dt><dd>{view.terms.durationSec / 60} minutes</dd>
        </dl>
        {view.terms.needsAgeProof && <section className={s.proof}>
          <strong>18+ check · Demo credentials</strong>
          <p className={s.note}>Your browser creates the proof. The shop receives the result and your approved address. Anyone can try these samples.</p>
          <label>Test credential
            <select id="age-sample" value={example} disabled={busy} onChange={e => {
              setExample(e.target.value); setMessage("");
            }}>
              <option value="">Choose a sample</option>
              <option value="minor">Under 18 · should be blocked</option>
              <option value="adult">Adult · eligible</option>
            </select>
          </label>
        </section>}
        {loadingFiles ? <p>Checking your files…</p> : files.length ? <label>Share from
          <select id="checkout-file" value={asset} onChange={e => setAsset(e.target.value)} disabled={busy}>
            {files.map(f => <option key={f.assetId} value={f.assetId}>
              {fileTitle(f)}
            </option>)}
          </select>
        </label> : <p>Need a file? <a href="/vault" target="_blank" rel="noopener">Upload a sample profile</a> in your vault, then reload this page.</p>}
        <p className={s.note}>You can stop future access in your vault. The shop can keep anything it already received. Use sample data only.</p>
        <div className={s.actions}>
          <button className="secondary" disabled={busy} onClick={() => decide(false)}>Decline</button>
          <button disabled={busy || !asset || (view.terms.needsAgeProof && !example)} onClick={() => decide(true)}>
            {view.terms.needsAgeProof ? "Prove 18+ and approve" : "Approve and return"}
          </button>
        </div>
      </> : !message && <p>Checking your vault…</p>}
      {message && <p className="err" role="alert">{message}</p>}
      {busy && <p role="status">Saving your decision…</p>}
    </article>
    <a href={SHOP}>Back to Fieldnote</a>
  </section>;
}
