import {NotAppliedNotice} from "@ctrlz/ui/feedback/NotAppliedNotice.tsx";
import {ProfileFrame} from "@ctrlz/ui/profiles/ProfileFrame.tsx";
import type {ReactNode} from "react";

// The frame of every page of a profile (header, switcher, tabs, lock banner, the 404 of an unknown id). The id is a path value, never a
// name; the frame asks the API for it and shows the section's 404 when it is not a profile of this tenant. Above each screen, the notice
// that the profile's last change has not reached DNS: the frame draws its children only once it has the profile, so the notice asks for
// nothing of an id that is not one.
export default async function ProfileLayout({children, params}: {children: ReactNode; params: Promise<{id: string}>}) {
  const {id} = await params;
  return (
    <ProfileFrame id={id}>
      <NotAppliedNotice id={id} />
      {children}
    </ProfileFrame>
  );
}
