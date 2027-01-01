import {ReauthProvider} from "@ctrlz/ui/auth/ReauthDialog.tsx";
import {StatisticsScreen} from "@ctrlz/ui/analytics/StatisticsScreen.tsx";
import {getTranslations} from "next-intl/server";

export async function generateMetadata() {
  const t = await getTranslations("shell");
  return {title: t("nav.statistics")};
}

// Spec p5-analytics 8.5. The page holds its own ReauthProvider because "Add custom rule" opens P2's rule dialog, whose write can answer
// reauth_required for a locked profile, and this page sits under no profile frame.
export default function Page() {
  return (
    <ReauthProvider>
      <StatisticsScreen />
    </ReauthProvider>
  );
}
