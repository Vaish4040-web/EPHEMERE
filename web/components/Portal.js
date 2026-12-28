"use client";

import { Children, cloneElement, useEffect, useState } from "react";
import { auth, bindAccount, portal } from "../lib/account";
import StatusPanel from "./StatusPanel";

export default function Portal({ role, children }) {
  const [account, setAccount] = useState(null);
  const [error, setError] = useState("");
  const [copied, setCopied] = useState(false);
  const person = role === "user";

  useEffect(() => {
    let live = true;
    const demo = role !== "admin" && new URLSearchParams(location.search).get("demo") === "1";
    async function load() {
      const user = demo && (await auth("options")).demo
        ? { demo: true, role, id: person ? "asha" : "quickdeliver" }
        : (await auth("me")).account;
      if (!live) return;
      if (!user || user.role !== role) return location.replace(user ? portal(user) : "/");
      bindAccount(user);
      setAccount(user);
    }
    function restore(e) { if (e.persisted) location.reload(); }
    window.addEventListener("pageshow", restore);
    load().catch(() => setError("Gateway unavailable. Start the services and reload."));
    return () => { live = false; window.removeEventListener("pageshow", restore); };
  }, [role]);

  async function leave() {
    try {
      if (!account.demo) await auth("logout", {}, account.id);
      location.replace("/");
    } catch { setError("Could not sign out. Check your connection and retry."); }
  }

  if (!account) return <p role="status">{error || "Checking your session…"}</p>;
  return <>
    <header className="filehead identity">
      <a href="/">EPHEMERE</a>
      <span>{account.demo ? (person ? "Demo · Asha" : "Company demo") : "@" + account.name}</span>
      <button className="secondary" onClick={leave}>{account.demo ? "Exit demo" : "Sign out"}</button>
    </header>
    {error && <p role="alert" className="err">{error}</p>}
    <h1>{person ? "Personal vault" : role === "admin" ? "Company reviews" : "Company portal"}</h1>
    {person && !account.demo && <div className="card invite">
      <strong>Your request code</strong>
      <p>Share this code with a company you trust. It lets them ask for data. You still decide what to approve.</p>
      <div className="btnrow"><code id="share-code">{account.code}</code>
        <button className="secondary" onClick={async () => {
          try { await navigator.clipboard.writeText(account.code); setCopied(true); }
          catch { setError("Select and copy the code manually."); }
        }}>{copied ? "Copied" : "Copy code"}</button>
      </div>
      <small>Verified means a local administrator reviewed the application. Always check the company and purpose.</small>
    </div>}
    {role === "org" && <p>Request one field at a time. Your username is visible to the person you contact.</p>}
    {Children.map(children, child => cloneElement(child, { account, demo: !!account.demo }))}
    <details><summary>Service status</summary><StatusPanel /></details>
  </>;
}
