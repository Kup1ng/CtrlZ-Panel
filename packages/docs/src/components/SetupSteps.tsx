"use client";

import {SECRET_VALUES, useGuide} from "@ctrlz/ui/setup/guide.ts";
import {SecretCopyNote} from "@ctrlz/ui/setup/SecretCopyNote.tsx";
import {Button} from "@heroui/react";
import {useLocale, useTranslations} from "next-intl";

import {StepList} from "./Steps.tsx";
import {EndpointPicker, useDocsView, ValueRow} from "./Values.tsx";

// `SetupSteps platform version` (p7 11.3): the steps of the wizard's own file for a platform, drawn as a list. It has no step text of its own,
// so the page and the wizard cannot say different things. The step's values come from the chosen Endpoint, or are placeholders. A step that
// sends the owner to the Addresses page, and the verification step, belong to the wizard and are not drawn here.

export function SetupSteps({platform, version}: {platform: string; version?: string}) {
  const t = useTranslations("docs");
  const locale = useLocale();
  const guide = useGuide(locale, platform);
  const {view, note} = useDocsView();
  if (guide.status === "loading") return <p className="text-muted my-4 text-sm">{t("values.loading")}</p>;
  if (guide.status === "error") {
    return (
      <div className="my-4 flex flex-wrap items-center gap-3 text-sm" role="alert">
        <span>{t("setupSteps.failed")}</span>
        <Button size="sm" variant="secondary" onPress={guide.retry}>
          {t("setupSteps.retry")}
        </Button>
      </div>
    );
  }
  const chosen = guide.guide.versions.find((v) => v.id === version) ?? guide.guide.versions[0];
  if (!chosen) return null;
  const secret = chosen.steps.some((s) => s.show?.some((k) => SECRET_VALUES.includes(k)));
  return (
    <div data-docs-setup={platform} data-docs-setup-version={chosen.id}>
      <EndpointPicker />
      {note ? <p className="text-muted my-2 text-xs">{t(`values.${note}`)}</p> : null}
      <StepList
        items={chosen.steps
          .filter((step) => !step.verify)
          .map((step) => (
            <div key={step.title} className="flex flex-col gap-2">
              <p className="font-medium">{step.title}</p>
              <p>{step.text}</p>
              {step.show?.map((name) => <ValueRow key={name} name={name} view={view} />)}
            </div>
          ))}
      />
      {view && secret ? <SecretCopyNote /> : null}
    </div>
  );
}
