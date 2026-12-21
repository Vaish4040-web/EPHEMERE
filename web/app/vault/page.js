import Link from "next/link";
import FilesPanel from "../../components/FilesPanel";
import HistoryPanel from "../../components/HistoryPanel";
import RequestsPanel from "../../components/RequestsPanel";
import StatusPanel from "../../components/StatusPanel";

export const metadata = { title: "Vault - EPHEMERE" };

export default function VaultPage() {
  return (
    <>
      <p><Link href="/">&larr; Home</Link></p>
      <h1>Vault</h1>
      <p>Signed in as <strong>Asha</strong> (demo account). Your files are encrypted in this browser before they leave it.</p>
      <StatusPanel />
      <FilesPanel />
      <RequestsPanel />
      <HistoryPanel />
    </>
  );
}
