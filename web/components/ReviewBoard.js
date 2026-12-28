"use client";

import { useCallback, useEffect, useState } from "react";
import { apiJson } from "../lib/session";
import s from "./Business.module.css";

const filters = ["pending", "verified", "rejected", "suspended"];

function Review({ item, reload }) {
  const [note, setNote] = useState("");
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);

  async function decide(decision) {
    if (decision !== "verified" && !note.trim()) return setError("Please write a reason for the company.");
    if (decision === "suspended" && !confirm("Suspend this company permanently and disable its key?")) return;
    setBusy(true); setError("");
    try {
      await apiJson("/api/admin/companies/" + item.id + "/review", {
        method: "POST", body: JSON.stringify({ decision, revision: item.revision, note }),
      });
      await reload();
    } catch (e) { setError(e.message); }
    finally { setBusy(false); }
  }

  return <article className={s.panel}>
    <div className={s.bar}>
      <h2>{item.business}</h2>
      <span className={s[item.status]}>{item.status}</span>
    </div>
    <p>@{item.username} · {new Date(item.updated * 1000).toLocaleString()}</p>
    <dl>
      <dt>Reference</dt><dd>{item.reference}</dd>
      <dt>Intended use</dt><dd>{item.purpose}</dd>
      {item.note && <><dt>Last decision</dt><dd>{item.note}</dd></>}
    </dl>
    {["pending", "verified"].includes(item.status) && <>
      <label>Note to company
        <textarea maxLength={240} placeholder="Required for rejection or suspension" value={note}
          onChange={e => setNote(e.target.value)} />
      </label>
      <div className="btnrow">
        {item.status === "pending" ? <>
          <button className={s.action} disabled={busy} onClick={() => decide("verified")}>Approve company</button>
          <button className="danger" disabled={busy} onClick={() => decide("rejected")}>Reject</button>
        </> : <button className="danger" disabled={busy} onClick={() => decide("suspended")}>Suspend company</button>}
      </div>
    </>}
    {error && <p role="alert" className="err">{error}</p>}
  </article>;
}

export default function ReviewBoard() {
  const [rows, setRows] = useState(null);
  const [filter, setFilter] = useState("pending");
  const [error, setError] = useState("");
  const load = useCallback(async () => {
    try { setRows((await apiJson("/api/admin/companies")).companies); setError(""); }
    catch (e) { setError(e.message); }
  }, []);
  useEffect(() => { load(); }, [load]);
  const shown = rows?.filter(row => row.status === filter);
  return <>
    <div className={s.bar}>
      <p>Review the business reference and purpose before approving. This is a manual local review.</p>
      <button className="secondary" onClick={load}>Refresh</button>
    </div>
    {error && <p role="alert" className="err">{error}</p>}
    {rows && <>
      <div className={s.tabs}>
        {filters.map(name => <button key={name} aria-pressed={filter === name} onClick={() => setFilter(name)}>
          {name}<b>{rows.filter(row => row.status === name).length}</b>
        </button>)}
      </div>
      {shown.length === 0 && <p className={s.panel}>No {filter} companies.</p>}
      {shown.map(item => <Review key={item.id + item.revision} item={item} reload={load} />)}
    </>}
  </>;
}
