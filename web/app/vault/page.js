import Portal from "../../components/Portal";
import FilesPanel from "../../components/FilesPanel";
import HistoryPanel from "../../components/HistoryPanel";
import RequestsPanel from "../../components/RequestsPanel";


export const metadata = { title: "Vault - EPHEMERE" };

export default function VaultPage() {
  return (
    <Portal role="user">
      <FilesPanel />
      <RequestsPanel />
      <HistoryPanel />
    </Portal>
  );
}
