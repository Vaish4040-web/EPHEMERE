"use client";

import { useCallback, useEffect, useState } from "react";
import { toB64 } from "../lib/bytes";
import { getOwnerKeys } from "../lib/keys";
import { approveRequest, denyRequest, listUserRequests, revokeGrant } from "../lib/requests";
import { sharingFiles, fileTitle } from "../lib/profile.mjs";
import { listFiles } from "../lib/vault";

const FIELDS = { address: "address", name: "name", phone: "phone number", blood_group: "blood group" };
const PURPOSES = { DELIVERY: "delivery", KYC: "an identity check", CONSULTATION: "a medical consultation" };
const length = (s) => (s >= 3600 ? `${s / 3600} hour` : s >= 60 ? `${s / 60} minute${s >= 120 ? "s" : ""}` : `${s} seconds`);

// Asha's inbox: who is asking for what, why and for how long. She decides, chooses a file, and can withdraw a permission at any time.
export default function RequestsPanel() {
  const [requests, setRequests] = useState([]);
  const [files, setFiles] = useState([]);
  const [myPk, setMyPk] = useState(null);
  const [pick, setPick] = useState({});          // requestId -> assetId
  const [credentials, setCredentials] = useState({});
  const [problems, setProblems] = useState({});
  const [busy, setBusy] = useState({});

  useEffect(() => { getOwnerKeys().then((k) => setMyPk(toB64(k.owner.pk.toCompressedBytes()))).catch(() => {}); }, []);

  const refresh = useCallback(async () => {
    try { setRequests(await listUserRequests()); setFiles(await listFiles()); }
    catch { /* the status panel already says when the gateway is down */ }
  }, []);

  useEffect(() => {
    refresh();
    const t = setInterval(refresh, 3000);
    window.addEventListener("ephemere-profile-saved", refresh);
    return () => {
      clearInterval(t);
      window.removeEventListener("ephemere-profile-saved", refresh);
    };
  }, [refresh]);

  // Only files made with THIS browser's keys can be shared from here.
  const mine = myPk ? sharingFiles(files, myPk) : [];
  const hidden = myPk ? files.filter(f => f.ownerPk !== myPk).length : 0;
  const selected = id => mine.find(f => f.assetId === pick[id])?.assetId ?? mine[0]?.assetId;

  async function act(request, action) {
    const id = request.requestId;
    setBusy((b) => ({ ...b, [id]: true })); setProblems((p) => ({ ...p, [id]: "" }));
    try {
      if (action === "approve") await approveRequest(request, selected(id), credentials[id]);
      else if (action === "deny") await denyRequest(id);
      else await revokeGrant(request.grantId);
      await refresh();
    } catch (e) {
      setProblems((p) => ({ ...p, [id]: e.message }));
    } finally { setBusy((b) => ({ ...b, [id]: false })); }
  }

  return (
    <div className="card" id="requests-card">
      <strong>Requests for your data</strong>
      {requests.length === 0 && <p className="note" id="no-requests">Nothing waiting.</p>}
      {requests.map((r) => (
        <div className="reqrow incoming" key={r.requestId} data-status={r.status} data-request={r.requestId}>
          <div>
            <strong>{r.business ? r.business + " (@" + r.org + ")" : r.org}</strong>
            {r.verified && <span className="pill allow">Verified company</span>}
            {r.verified === false && <span className="pill deny">Company unavailable</span>} wants your <strong>{FIELDS[r.field] ?? r.field}</strong> for {PURPOSES[r.purpose] ?? r.purpose},
            for {length(r.durationSec)}.
            <span className={`pill ${r.status}`}>{r.status}</span>
          </div>
          {r.status === "pending" && (
            <>
              {r.needsAgeProof && (
                <label className="field">18+ proof required · Simulated credential
                  <select value={credentials[r.requestId] ?? "adult"} disabled={busy[r.requestId]}
                    onChange={(e) => setCredentials((prev) => ({ ...prev, [r.requestId]: e.target.value }))}>
                    <option value="adult">Demo adult</option>
                    <option value="minor">Demo minor (15 years old)</option>
                  </select>
                  <span className="note">Your browser proves eligibility. Your birth date stays here.</span>
                </label>
              )}
              {mine.length === 0 && <p className="note">Upload a file from this browser first, so there is something to share from.</p>}
              {mine.length > 0 && (
                <div className="btnrow">
                  <label className="field">Share from this file
                    <select className="pick-file" value={selected(id)} onChange={(e) => setPick((p) => ({ ...p, [r.requestId]: e.target.value }))}>
                      {mine.map((f) => <option key={f.assetId} value={f.assetId}>{fileTitle(f)}</option>)}
                    </select>
                  </label>
                  <button className="approve-btn" onClick={() => act(r, "approve")} disabled={busy[r.requestId] || r.verified === false}>{r.needsAgeProof ? (busy[r.requestId] ? "Working…" : "Prove 18+ and approve") : "Approve"}</button>
                  <button className="secondary deny-btn" onClick={() => act(r, "deny")} disabled={busy[r.requestId]}>Deny</button>
                </div>
              )}
              {hidden > 0 && <p className="note hidden-note">{hidden} other file(s) were uploaded with different keys (another browser, or cleared browser data) and cannot be shared from here.</p>}
              <p className="note">{r.org} will only receive this one field, never the whole file, and only until the time is up.</p>
            </>
          )}
          {r.status === "approved" && (
            <div className="btnrow">
              <span className="note">Allowed until {new Date(r.expiresAt * 1000).toLocaleTimeString()}.</span>
              <button className="danger revoke-btn" onClick={() => act(r, "revoke")} disabled={busy[r.requestId]}>Revoke now</button>
            </div>
          )}
          {r.status === "revoked" && <p className="note">You withdrew this permission.</p>}
          {r.status === "expired" && <p className="note">The time is up. The permission pieces were deleted.</p>}
          {problems[r.requestId] && <p className="err req-error">{problems[r.requestId]}</p>}
        </div>
      ))}
    </div>
  );
}
