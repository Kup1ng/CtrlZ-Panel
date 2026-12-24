"use client";

import {useBlockPage} from "@ctrlz/api-client/hooks/blockPage.ts";
import {Alert, Skeleton} from "@heroui/react";
import {useTranslations} from "next-intl";

import {SectionError} from "../../feedback/SectionError.tsx";
import {BlockPageForm} from "./BlockPageForm.tsx";

// What opens under the Block Response row when Branded is the stored mode (P4b 14.2): the fixed notice about HTTPS and the page's fields with the
// preview. The root certificate is a section of its own below the options (BlockRootCard), since a down location needs it too. It reads the page
// only while it is shown, so a profile that is not Branded costs no request.

export function BlockPageSection({profileId, readOnly}: {profileId: string; readOnly: boolean}) {
  const t = useTranslations("rules");
  const page = useBlockPage(profileId);
  return (
    <div className="flex flex-col gap-4" data-testid="block-page-section">
      <Alert status="warning" data-testid="block-page-notice">
        <Alert.Indicator />
        <Alert.Content>
          <Alert.Title>{t("options.blockPage.notice.title")}</Alert.Title>
          <Alert.Description>{t("options.blockPage.notice.text")}</Alert.Description>
        </Alert.Content>
      </Alert>
      {page.isError && !page.data ? (
        <SectionError error={page.error} onRetry={() => void page.refetch()} />
      ) : !page.data ? (
        <div role="status" aria-label={t("options.loading")}>
          <Skeleton className="h-64 w-full rounded-(--radius-box)" />
        </div>
      ) : (
        <BlockPageForm profileId={profileId} page={page.data} readOnly={readOnly} />
      )}
    </div>
  );
}
