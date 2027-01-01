import { redirect } from "next/navigation";

export default function Home() {
  redirect("/function/projects");
  return <>Coming Soon</>;
}
