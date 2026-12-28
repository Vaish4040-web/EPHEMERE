import Portal from "../../components/Portal";
import BusinessPanel from "../../components/BusinessPanel";


export const metadata = { title: "Company - EPHEMERE" };

export default function CompanyPage() {
  return (
    <Portal role="org">
      <BusinessPanel />
    </Portal>
  );
}
