import {getTranslations} from "next-intl/server";

import {FeedbackPage} from "@ctrlz/ui/admin/feedback/FeedbackPage.tsx";

export async function generateMetadata() {
  const t = await getTranslations("p7");
  return {title: t("feedback.title")};
}

// A client component: the data comes from the browser through the generated client, and the shell's gate has already asked `/me`.
export default function Page() {
  return <FeedbackPage />;
}
