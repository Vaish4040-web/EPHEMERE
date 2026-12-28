"use client";

import { useState } from "react";
import { listFiles, openFile, uploadFile } from "../lib/vault";
import { blankProfile, cleanProfile, GROUPS, PROFILE_LABEL } from "../lib/profile.mjs";
import s from "./ProfilePanel.module.css";

export default function ProfilePanel({ files, pk, refresh }) {
  const versions = files.filter(f => f.label === PROFILE_LABEL && f.ownerPk === pk);
  const latest = versions[0];
  const [draft, setDraft] = useState(null);
  const [base, setBase] = useState(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");

  async function edit() {
    setBusy(true); setNotice(""); setError("");
    try {
      const saved = latest ? cleanProfile(JSON.parse((await openFile(latest.assetId)).text)) : {};
      setBase(latest?.assetId);
      setDraft({ ...blankProfile(), ...saved });
    } catch (e) {
      setError("Could not open your profile. " + e.message);
    } finally { setBusy(false); }
  }

  async function save(event) {
    event.preventDefault();
    setBusy(true); setError("");
    try {
      const data = cleanProfile(draft);
      const current = (await listFiles()).find(f => f.label === PROFILE_LABEL && f.ownerPk === pk);
      if (current?.assetId !== base) {
        await refresh();
        throw new Error("A newer version exists. Cancel and reopen the profile before editing.");
      }
      const bytes = new TextEncoder().encode(JSON.stringify(data, null, 2));
      await uploadFile({ label: PROFILE_LABEL, bytes });
      setDraft(null);
      setNotice("Encrypted profile saved. New requests can use this version.");
      await refresh();
      window.dispatchEvent(new Event("ephemere-profile-saved"));
    } catch (e) { setError(e.message); }
    finally { setBusy(false); }
  }

  const field = name => ({
    id: "profile-" + name, value: draft[name],
    onChange: e => setDraft({ ...draft, [name]: e.target.value }),
  });

  return <section id="personal-profile" className={s.panel}>
    <div className={s.heading}>
      <div>
        <span className={s.kicker}>PERSONAL DATA</span>
        <h2>My profile</h2>
      </div>
      {!draft && <button id="edit-profile" onClick={edit} disabled={!pk || busy}>
        {latest ? "Edit profile" : "Create profile"}
      </button>}
    </div>
    {latest && <p className={s.stamp}>Version {versions.length} · Saved {new Date(latest.createdAt).toLocaleString()}</p>}
    <p>Use fictional details. Your browser encrypts the profile before upload. Choose which fields to fill in.</p>
    {draft && <form autoComplete="off" onSubmit={save}>
      <fieldset disabled={busy} className={s.grid}>
        <label>Full name
          <input {...field("name")} maxLength={120} placeholder="Maya Rao" />
        </label>
        <label>Phone number
          <input {...field("phone")} type="tel" maxLength={30} placeholder="+91 90000 00000" />
        </label>
        <label className={s.wide}>Delivery address
          <textarea {...field("address")} maxLength={500} placeholder="Building, street, city and PIN code" />
        </label>
        <label>Blood group
          <select {...field("blood_group")}>
            <option value="">Leave blank</option>
            {GROUPS.map(group => <option key={group}>{group}</option>)}
          </select>
        </label>
        <p className={s.hint}>Age checks use a separate signed test credential. Your profile does not need a birth date.</p>
      </fieldset>
      <p className={s.hint}>Blank fields are omitted. Each save creates a new file. Older files stay in the vault. Existing permissions still refer to the older file until revoked or expired.</p>
      <div className={s.actions}>
        <button type="submit" disabled={busy}>{busy ? "Saving…" : "Save encrypted profile"}</button>
        <button type="button" className="secondary" disabled={busy}
          onClick={() => { setDraft(null); setError(""); }}>Cancel</button>
      </div>
    </form>}
    {error && <p role="alert" className="err">{error}</p>}
    {notice && <p role="status" className={s.stamp}>{notice}</p>}
  </section>;
}
