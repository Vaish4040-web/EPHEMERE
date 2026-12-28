"use client";

import { useEffect, useState } from "react";
import { auth, portal } from "../lib/account";
import s from "./entry.module.css";

function Seal() {
  return <svg className={s.seal} viewBox="0 0 320 210" fill="none" aria-hidden="true">
    <g transform="translate(160 105)" stroke="currentColor">
      {Array.from({length:36}, (_,i) => <ellipse key={i} rx="128" ry="64"
        transform={`rotate(${i*5}) scale(${1-.28*Math.sin(i*Math.PI/36)})`} opacity=".46" />)}
      <circle r="54" fill="#123d38" strokeWidth="2" />
      <path d="M-14 -4v-10a14 14 0 0 1 28 0v10" strokeWidth="4"/>
      <rect x="-23" y="-5" width="46" height="34" rx="8" fill="currentColor"/>
      <path d="M0 9v7" stroke="#123d38" strokeWidth="5" strokeLinecap="round"/>
    </g>
  </svg>;
}

export default function Home() {
  const [signup, setSignup] = useState(false);
  const [role, setRole] = useState("user");
  const [demo, setDemo] = useState(false);
  const [account, setAccount] = useState(null);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(true);
  useEffect(() => {
    Promise.all([auth("me"), auth("options")]).then(([session, options]) => {
      setAccount(session.account); setDemo(options.demo);
    }).catch(() => setError("Gateway unavailable. Start the services and reload."))
      .finally(() => setBusy(false));
  }, []);

  async function submit(event) {
    event.preventDefault();
    const data = Object.fromEntries(new FormData(event.currentTarget));
    setError(""); setBusy(true);
    try {
      const result = await auth(signup ? "register" : "login", signup ? { ...data, role } : data);
      const resume = new URLSearchParams(location.search).get("resume") === "checkout";
      location.replace(resume && result.account.role === "user" ? "/consent" : portal(result.account));
    } catch (e) { setError(e.message); setBusy(false); }
  }

  return <div className={s.entry}>
    <div className={s.brand}><span className={s.dot} /> EPHEMERE</div>
    <div className={s.panel}>
      <section className={s.intro}>
        <Seal />
        <h1>Share one detail.<br/>Keep the rest private.</h1>
        <p>Decide who can see a field, how long they can use it, and when to withdraw access.</p>
      </section>
      <section className={s.form}>
        {account ? <>
          <h2>Welcome back</h2>
          <p>Signed in as @{account.name}</p>
          <a className={s.primary} href={portal(account)}>Open {account.role === "user" ? "vault" : account.role === "admin" ? "company reviews" : "company portal"} →</a>
        </> : <>
          <h2>{signup ? "Create an account" : "Sign in"}</h2>
          <p>{signup ? "Choose how you’ll use EPHEMERE." : "Access your vault or company portal."}</p>
          <form onSubmit={submit} key={String(signup)}>
            {signup && <div className={s.roles} role="group" aria-label="Account type">
              {["user", "org"].map(id => <button key={id} type="button" aria-pressed={role === id}
                onClick={() => setRole(id)}>{id === "user" ? "Personal" : "Company"}</button>)}
            </div>}
            {signup && <small>{role === "user" ? "Keep this browser’s data. Your password alone cannot restore file keys." :
              "After registration, submit your company details for administrator review."}</small>}
            <label>Username
              <input name="name" autoComplete="username" autoCapitalize="none" required maxLength={30}
                pattern="[a-zA-Z][a-zA-Z0-9_]{2,29}" title="3–30 letters, numbers or underscores. Start with a letter." />
            </label>
            {signup && <small>3–30 letters, numbers or underscores. Start with a letter.</small>}
            <label>Password
              <input type="password" name="password" required minLength={15} maxLength={128}
                autoComplete={signup ? "new-password" : "current-password"} />
            </label>
            {signup && <small>Use 15–128 characters. A long passphrase works well.</small>}
            <button disabled={busy} className={s.primary}>{signup ? "Create account" : "Sign in"} →</button>
          </form>
          <button type="button" className={s.link} disabled={busy}
            onClick={() => { setSignup(!signup); setError(""); }}>
            {signup ? "Already registered? Sign in" : "Create an account"}
          </button>
        </>}
        {error && <p role="alert" className="err">{error}</p>}
      </section>
    </div>
    <footer className={s.footer}>
      <a href="/lab">Browser self-test</a>
      {demo && <><a href="/vault?demo=1">Demo vault</a><a href="/company?demo=1">Demo company</a>
        <a href="/benchmark">Benchmark</a></>}
    </footer>
  </div>;
}
