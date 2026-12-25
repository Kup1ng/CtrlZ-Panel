import {isLocale} from "@ctrlz/i18n/locale.ts";
import {redirect} from "@ctrlz/i18n/navigation.ts";
import {isUuid} from "@ctrlz/api-client/hooks/support.ts";
import {endpointHref} from "@ctrlz/ui/endpoints/endpointRoutes.ts";
import {notFound} from "next/navigation";

// next.config.ts answers the address of an Endpoint before this page: a redirect() here runs in the browser, after the shell's gate, and lost the
// query and a dialog pressed in that moment. This page is left for the 404 of a name that is no id.
export default async function Page({params}: {params: Promise<{id: string; locale: string}>}) {
  const {id, locale} = await params;
  if (!isUuid(id) || !isLocale(locale)) notFound();
  redirect({href: endpointHref(id, "clients"), locale});
}
