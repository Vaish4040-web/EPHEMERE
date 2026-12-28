import Portal from "../../components/Portal";
import ReviewBoard from "../../components/ReviewBoard";

export const metadata = { title: "Company reviews · EPHEMERE" };

export default function AdminPage() {
  return <Portal role="admin"><ReviewBoard /></Portal>;
}
