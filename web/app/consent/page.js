"use client";

import { useEffect, useState } from "react";
import { auth, bindAccount } from "../../lib/account";
import { apiJson } from "../../lib/session";
import { approveRequest, denyRequest } from "../../lib/requests";
import { listFiles } from "../../lib/vault";
import { getOwnerKeys } from "../../lib/keys";
import { toB64 } from "../../lib/bytes";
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
      const mine = all.filter(f => f.ownerPk === toB64(owner.pk.toCompressedBytes()));
      setFiles(mine);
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
        if (yes) await approveRequest(request, asset);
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
        <p><strong>{view.terms.org}</strong> wants your delivery address for a sample order.</p>
        <dl>
          <dt>Shared field</dt><dd>Address only</dd>
          <dt>Purpose</dt><dd>Delivery</dd>
          <dt>Access window</dt><dd>{view.terms.durationSec / 60} minutes</dd>
        </dl>
        {files.length ? <label>Share from
          <select value={asset} onChange={e => setAsset(e.target.value)} disabled={busy}>
            {files.map(f => <option key={f.assetId} value={f.assetId}>
              {f.label} · {new Date(f.createdAt).toLocaleString()}
            </option>)}
          </select>
        </label> : <p>Need a file? <a href="/vault" target="_blank" rel="noopener">Upload a sample profile</a> in your vault, then reload this page.</p>}
        <p className={s.note}>You can stop future access in your vault. The shop can keep anything it already received. Use sample data only.</p>
        <div className={s.actions}>
          <button className="secondary" disabled={busy} onClick={() => decide(false)}>Decline</button>
          <button disabled={busy || !asset} onClick={() => decide(true)}>Approve and return</button>
        </div>
      </> : !message && <p>Checking your vault…</p>}
      {message && <p className="err" role="alert">{message}</p>}
      {busy && <p role="status">Saving your decision…</p>}
    </article>
    <a href={SHOP}>Back to Fieldnote</a>
  </section>;
}
