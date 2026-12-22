"use client";

import { useCallback, useEffect, useRef, useState } from "react";
import { verifyHistory } from "../lib/history.mjs";
import { apiJson } from "../lib/session";
import { getHistory } from "../lib/requests";

const FIELDS = { address: "address", name: "name", phone: "phone number", blood_group: "blood group" };
const REASONS = {
  REQUEST_NOT_APPROVED: "it was not approved", GRANT_REVOKED: "you had withdrawn it", GRANT_EXPIRED: "the time was up",
  GRANT_UNAVAILABLE: "the permission was no longer available", USER_DENIED: "you said no",
};

function sentence(e) {
  const f = FIELDS[e.field] ?? e.field;
  switch (e.type) {
    case "ZK_VERIFIED": return `18+ proof verified for ${e.orgName}`;
    case "ZK_FAILED": return `18+ proof was not accepted for ${e.orgName}`;
    case "REQUEST_CREATED": return `${e.orgName} asked for your ${f}`;
    case "GRANT_APPROVED": return `You approved ${e.orgName}'s request for your ${f}`;
    case "ACCESS_ALLOWED": return `${e.orgName} received your ${f}`;
    case "REVOKED": return `You withdrew ${e.orgName}'s permission for your ${f}`;
    case "EXPIRED": return `${e.orgName}'s permission for your ${f} ended: the time was up`;
    case "ACCESS_DENIED":
      return e.reason === "USER_DENIED" ? `You said no to ${e.orgName}'s request for your ${f}`
        : `${e.orgName} was refused your ${f}: ${REASONS[e.reason] ?? e.reason}`;
    default: return `${e.type} (${e.orgName})`;
  }
}

// The current Vault is fixed to Asha. Keep the checkpoint separate from the browser's file keys.
const STORAGE = "ephemere.audit.v1.asha";

async function compare(view, saved) {
  const { publicKey } = await apiJson("/api/audit/public-key");
  const size = saved?.checkpoint?.size;
  const proof = size > 0 && size < view.checkpoint.size
    ? await apiJson("/api/audit/consistency?oldSize=" + size) : undefined;
  return verifyHistory(view, publicKey, saved, proof);
}

export default function HistoryPanel() {
  const [data, setData] = useState(null);
  const [status, setStatus] = useState(null);
  const [busy, setBusy] = useState(false);
  const [example, setExample] = useState("");
  const [offline, setOffline] = useState(false);
  const lock = useRef(false);
  const generation = useRef(0);

  const refresh = useCallback(async () => {
    if (lock.current) return;
    const token = ++generation.current;
    try {
      const next = await getHistory();
      if (token !== generation.current) return;
      setOffline(false);
      // Keep a verified snapshot only while its root and displayed events are unchanged.
      setData(old => old && old.checkpoint.root === next.checkpoint.root &&
        old.checkpoint.size === next.checkpoint.size &&
        JSON.stringify(old.events) === JSON.stringify(next.events) ? old : next);
    } catch {
      if (token === generation.current) setOffline(true);
    }
  }, []);
  useEffect(() => {
    refresh();
    const timer = setInterval(refresh, 3000);
    return () => { clearInterval(timer); generation.current++; };
  }, [refresh]);

  async function check() {
    if (lock.current) return;
    lock.current = true;
    generation.current++;
    setBusy(true);
    setStatus(null);
    setExample("");
    try {
      const original = localStorage.getItem(STORAGE);
      const saved = original === null ? null : JSON.parse(original);
      if (original !== null && !saved?.checkpoint) throw new Error("Unreadable saved checkpoint.");
      const view = await getHistory();
      setData(view);
      setOffline(false);
      const result = await compare(view, saved);
      if (localStorage.getItem(STORAGE) !== original) throw new Error("Another tab updated the checkpoint. Retry.");
      localStorage.setItem(STORAGE, JSON.stringify(result));
      const note = !saved ? "First check. This browser saved the signing key and checkpoint."
        : saved.checkpoint.size === view.checkpoint.size ? "The saved root still matches."
        : "The log extends the checkpoint saved at " + saved.checkpoint.size + " entries.";
      setStatus({ view, result, note });
    } catch (e) {
      setStatus({ error: e.name === "NotSupportedError" ? "This browser lacks Ed25519 support." : e.message || "Verification unavailable." });
    } finally {
      setBusy(false);
      lock.current = false;
    }
  }

  async function demonstrate() {
    const copy = structuredClone(data);
    copy.events[0].decision = copy.events[0].decision === "deny" ? "allow" : "deny";
    try {
      await verifyHistory(copy, status.result.publicKey, status.result);
      setExample("Unexpected result. The edited copy passed.");
    } catch (e) {
      setExample("Demo only · " + e.message + " The original log is unchanged.");
    }
  }

  const events = data && Array.isArray(data.events) ? [...data.events].reverse() : [];
  const verified = !offline && status?.view === data && !!status?.result;
  return (
    <div className="card" id="history-card" data-count={events.length}>
      <div className="filehead">
        <strong>Your history</strong>
        <button id="verify-history" disabled={busy} onClick={check}>{busy ? "Checking…" : "Verify history"}</button>
      </div>
      <div role="status" aria-live="polite" id="verification-result">
        {offline && <p className="err">History unavailable. Check the gateway and try again.</p>}
        {status?.error && <p className="err">Verification failed · {status.error} No checkpoint saved for this attempt.</p>}
        {verified && <>
          <p className="ok">Signature verified · {events.length} event fingerprints checked</p>
          <p className="note">{status.note}</p>
          {events.length > 0 && <button className="secondary" id="demo-edit" onClick={demonstrate}>Test an edited copy</button>}
          {example && <p className="note" id="demo-result">{example}</p>}
        </>}
        {!busy && !verified && !status?.error && !offline &&
          <p className="note">{status?.result ? "History changed. Verify this snapshot again." : "Check the signature and each event in this browser."}</p>}
      </div>
      <p className="note">The first check trusts the key received from the gateway. Company names and field labels are additional context outside the signed event.</p>
      {data && <details id="checkpoint-note">
        <summary>Log checkpoint · {data.checkpoint.size} entries</summary>
        <p className="mono">Root · {data.checkpoint.root}</p>
        {verified && <p className="mono">Signing key · {status.result.publicKey}</p>}
      </details>}
      {data && events.length === 0 && <p className="note">No events to show.</p>}
      {events.map((e) => (
        <div className="histrow history-event" key={e.seq} data-type={e.type} data-reason={e.reason}>
          <span className={`pill ${e.decision === "allow" ? "allow" : e.decision === "deny" ? "deny" : "na"}`}>#{e.seq}</span>
          <span>{sentence(e)}</span>
          <span className="mono" title={`leaf ${e.leafHash}`}>{new Date(e.ts).toLocaleString()}</span>
        </div>
      ))}
    </div>
  );
}
