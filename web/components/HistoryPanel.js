"use client";

import { useCallback, useEffect, useState } from "react";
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

// Asha's own history, straight from the tamper-evident audit log. Each line has a proof that it is in the log.
export default function HistoryPanel() {
  const [data, setData] = useState(null);

  const refresh = useCallback(async () => { try { setData(await getHistory()); } catch { /* shown by the status panel */ } }, []);
  useEffect(() => { refresh(); const t = setInterval(refresh, 3000); return () => clearInterval(t); }, [refresh]);

  const events = data ? [...data.events].reverse() : [];
  return (
    <div className="card" id="history-card" data-count={events.length}>
      <strong>Your history</strong>
      {events.length === 0 && <p className="note">Nothing has happened yet.</p>}
      {events.map((e) => (
        <div className="histrow history-event" key={e.seq} data-type={e.type} data-reason={e.reason}>
          <span className={`pill ${e.decision === "allow" ? "allow" : e.decision === "deny" ? "deny" : "na"}`}>#{e.seq}</span>
          <span>{sentence(e)}</span>
          <span className="mono" title={`leaf ${e.leafHash}`}>{new Date(e.ts).toLocaleTimeString()}</span>
        </div>
      ))}
      {data && (
        <p className="note" id="checkpoint-note">
          The log holds {data.checkpoint.size} signed, chained events. Latest fingerprint: {data.checkpoint.root.slice(0, 16)}...
          Checking this history inside your browser comes in step M6.
        </p>
      )}
    </div>
  );
}
