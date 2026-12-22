"use client";

import Link from "next/link";
import { useState } from "react";
import { prepare, trial } from "../../lib/benchmark";
import { csv, metrics, summary } from "../../lib/measurements.mjs";
import styles from "./page.module.css";

const ms = x => x < 0.005 ? "<0.01" : x.toLocaleString("en-US", { minimumFractionDigits:2, maximumFractionDigits:2 });

export default function Benchmark() {
  const [size,setSize] = useState(1);
  const [runs,setRuns] = useState(1);
  const [rows,setRows] = useState([]);
  const [stage,setStage] = useState("");
  const [error,setError] = useState("");
  const [running,setRunning] = useState(false);

  async function start() {
    setRunning(true); setRows([]); setError(""); setStage("Checking services and demo credentials…");
    try {
      const env = await prepare();
      for (let i = 1; i <= runs; i++) {
        const row = await trial(env, size * 1024, name => setStage("Trial " + i + " of " + runs + " · " + name));
        setRows(old => [...old, row]);
      }
      setStage("All checks passed");
    } catch (e) {
      setError(e.code || e.message || "Check the gateway and M5 proof files.");
    } finally { setRunning(false); }
  }

  const stats = rows.length ? metrics.map(([key,label]) => ({key,label,...summary(rows.map(r => r.values[key]))})) : [];
  const total = stats.at(-1);
  const peak = Math.max(0.01,...stats.slice(0,-1).map(x => x.median));
  return (
    <div className={styles.bench}>
      <Link href="/">← EPHEMERE</Link>
      <h1>Delivery benchmark</h1>
      <p>Follow one encrypted profile through age verification, address sharing, revocation and audit verification.</p>
      <section className="card">
        <div className={styles.controls}>
          <label>Profile size
            <select value={size} disabled={running} onChange={e => setSize(Number(e.target.value))}>
              {[1,64,256].map(n => <option key={n} value={n}>{n} KiB</option>)}
            </select>
          </label>
          <label>Trials
            <select value={runs} disabled={running} onChange={e => setRuns(Number(e.target.value))}>
              {[1,3,5,10].map(n => <option key={n}>{n}</option>)}
            </select>
          </label>
          <button disabled={running} id="start-m7" onClick={start}>{running ? "Running…" : "Run benchmark"}</button>
        </div>
        <p className="note">Each trial stores one synthetic profile and adds six audit events using Tester and TestCo. Keep this tab open until it finishes.</p>
        {stage && <div role="status" id="m7-status" className={error ? "err" : running ? "" : "ok"}>
          {error ? "Stopped during " + stage + " · " + error : stage}
        </div>}
      </section>
      {!!rows.length && <>
        <section className="card">
          <div className="filehead">
            <strong>{rows.length} completed · {rows[0].bytes / 1024} KiB · {ms(total.median)} ms median end to end</strong>
            {!running && <a download="ephemere-trials.csv" href={"data:text/csv;charset=utf-8," + encodeURIComponent(csv(rows))}>Download CSV</a>}
          </div>
          <p>Only the address was returned. A retry after revocation was denied. The audit proof passed and the edited copy failed.</p>
          <div className={styles.scroll}>
            <table>
              <caption>Elapsed time in milliseconds · Bars compare median times</caption>
              <thead><tr><th>Operation</th><th>Median</th><th>Min</th><th>Max</th></tr></thead>
              <tbody>{stats.map(r => <tr key={r.key}>
                <th scope="row">{r.label}
                  {r.key !== "total" && <div className={styles.bar}><i style={{width:100*r.median/peak+"%"}} /></div>}
                </th>
                <td>{ms(r.median)}</td><td>{ms(r.min)}</td><td>{ms(r.max)}</td>
              </tr>)}</tbody>
            </table>
          </div>
          <p className="note">Upload and retrieval include gateway overhead. Approval includes server proof verification. Total time also includes preparation within each trial and integrity checks.</p>
        </section>
      </>}
      <details className="card">
        <summary>How to read the results</summary>
        <p>The median is the middle time after sorting trials. With one trial, all three columns show the same time. Keep runs from different computers and profile sizes separate.</p>
        <p>Initial sign-in, library loading and the first checkpoint are outside the timer. Later trials may benefit from caching. Each audit check covers more events as the log grows.</p>
      </details>
    </div>
  );
}
