"use client";

import {toast} from "@heroui/react";
import {useRenameProfile, type Profile} from "@ctrlz/api-client/hooks/profiles.ts";
import {sessionGuard} from "@ctrlz/api-client/sessionEnd.ts";
import {useTranslations} from "next-intl";
import {useEffect, useRef, useState} from "react";

import {UrlModal} from "../dialog/UrlModal.tsx";
import {parseProfileDialog} from "../dialog/dialogValues.ts";
import type {UrlDialog} from "../dialog/useUrlDialog.ts";
import {useScreenFieldText} from "../feedback/useScreenFieldText.ts";
import {AuthForm} from "../forms/AuthForm.tsx";
import {EditorActions} from "../forms/EditorActions.tsx";
import {FormError} from "../forms/FormError.tsx";
import {cleanProse, nameLength} from "../forms/invisible.ts";
import {useApiForm} from "../forms/useApiForm.ts";
import {PROFILE_NAME_MAX} from "./AddProfileDialog.tsx";
import {ProfileNameField} from "./ProfileNameField.tsx";

// Spec p2 9.2, 3.7 (`PATCH /profiles/{id}`). `profileDialog=rename` on a profile's page: the one place a name changes, so a profile no longer
// has to be duplicated and deleted to get a new name. A locked profile cannot be renamed (423): the header turns the button off, and a
// dialog opened by its address, or over a lock taken in another session, shows the server's own answer. The name is the same text rules as
// Add and Duplicate (cleaned, 1 to 64 code points). Asking for the name it already has closes the dialog without a request.

export function RenameProfileDialog({dialog, profile}: {dialog: UrlDialog; profile: Profile}) {
  const t = useTranslations("profiles");
  const open = parseProfileDialog(dialog.value) === "rename";
  const [busy, setBusy] = useState(false);
  const [dirty, setDirty] = useState(false);
  return (
    <UrlModal dialog={dialog} isOpen={open} isLocked={busy} isDirty={dirty} title={t("dialogs.rename.title", {name: profile.name})}>
      {open ? <RenameForm profile={profile} onClose={dialog.close} onBusy={setBusy} onDirty={setDirty} /> : null}
    </UrlModal>
  );
}

function RenameForm({profile, onClose, onBusy, onDirty}: {profile: Profile; onClose: () => void; onBusy: (busy: boolean) => void; onDirty: (dirty: boolean) => void}) {
  const t = useTranslations("profiles");
  const fieldText = useScreenFieldText();
  const rename = useRenameProfile();
  const form = useApiForm({focus: "name", fieldNamespace: "profiles"});
  const [name, setName] = useState(profile.name);
  const [pending, setPending] = useState(false);
  const busy = useRef(false);
  const dirty = cleanProse(name) !== profile.name;
  useEffect(() => {
    onDirty(dirty);
    return () => onDirty(false);
  }, [dirty, onDirty]);

  async function submit() {
    if (busy.current || form.blocked) return;
    const clean = cleanProse(name);
    if (clean === "") return form.setFieldError("name", fieldText("required", "name"));
    if (nameLength(clean) > PROFILE_NAME_MAX) return form.setFieldError("name", fieldText("too_long", "name"));
    if (clean === profile.name) return onClose();
    busy.current = true;
    setPending(true);
    onBusy(true);
    form.clear();
    // An answer that arrives after the session ended is not the present person's: nothing is toasted (S1-r3-5).
    const alive = sessionGuard();
    try {
      await rename.mutateAsync({id: profile.id, name: clean});
      if (!alive()) return;
      busy.current = false;
      setPending(false);
      onBusy(false);
      toast.success(t("dialogs.rename.done", {name: clean}));
      onClose();
    } catch (error) {
      if (!alive()) return;
      busy.current = false;
      setPending(false);
      onBusy(false);
      form.fail(error, {rename: {"/name": "name"}});
    }
  }

  return (
    <AuthForm form={form} onSubmit={() => void submit()}>
      <ProfileNameField
        label={t("dialogs.rename.name")}
        hint={t("dialogs.nameHint", {max: PROFILE_NAME_MAX})}
        value={name}
        isDisabled={pending}
        {...form.bind("name", setName)}
      />
      <FormError error={form.formError} form={form} onRetry={() => void submit()} />
      <EditorActions submitLabel={t("dialogs.rename.submit")} isPending={pending} retryIn={form.retryIn} onCancel={onClose} />
    </AuthForm>
  );
}
