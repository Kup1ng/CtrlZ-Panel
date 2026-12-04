import {ActivityLogScreen} from "@ctrlz/ui/analytics/activity/ActivityLogScreen.tsx";
import {ReauthProvider} from "@ctrlz/ui/auth/ReauthDialog.tsx";
import {getTranslations} from "next-intl/server";

export async function generateMetadata() {
  const t = await getTranslations("shell");
  return {title: t("nav.activityLog")};
}

// Spec p5-analytics 8.7. The page holds its own ReauthProvider because Create rule and Edit log entry open P2's rule dialog, whose write can
// answer reauth_required for a locked profile, and this page sits under no profile frame.
export default function Page() {
  return (
    <ReauthProvider>
      <ActivityLogScreen />
    </ReauthProvider>
  );
}
