import Portal from "../../components/Portal";
import CompanyPanel from "../../components/CompanyPanel";


export const metadata = { title: "Company - EPHEMERE" };

export default function CompanyPage() {
  return (
    <Portal role="org">
      <CompanyPanel />
    </Portal>
  );
}
