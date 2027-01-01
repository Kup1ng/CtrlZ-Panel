import {FreeDnsScreen} from "@ctrlz/ui/freeDns/FreeDnsScreen.tsx";
import {getTranslations} from "next-intl/server";

// p7 11.7, Plan T-558. A page with no shell and no session, in a route group of its own: outside `(shell)`, so the proxy's prefixes do not gate it, and
// outside `(public)`, which holds the page of a secret link. The file reads nothing: the addresses come from `GET /public/free-dns` in the browser, so the
// page is the same for everyone and no build holds an address.
export async function generateMetadata() {
  const t = await getTranslations("docs");
  return {title: t("freeDns.title")};
}

export default function Page() {
  return <FreeDnsScreen />;
}
