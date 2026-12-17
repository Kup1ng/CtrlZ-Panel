"use client";

import {useEndpoints} from "@ctrlz/api-client/hooks/endpoints.ts";
import {useEffect} from "react";

import {previewAccess, type PreviewAccess} from "./previewModel.ts";

/**
 * Whether a mode choice on this profile opens the preview (previewModel `previewAccess`). It reads the Endpoint list, the page the Endpoints screen
 * has cached, only when the profile has an Endpoint, and reads on to the last page while no Full Endpoint of the profile has turned up: "none of them
 * is Full" is a statement about all of them. Until it is known the answer is to ask.
 */
export function usePreviewAccess(profileId: string, refCount: number): PreviewAccess {
  const list = useEndpoints({}, {enabled: refCount > 0});
  const {hasNextPage, isFetchingNextPage, fetchNextPage, endpoints} = list;
  const seenFull = endpoints.some((e) => (e.profile_id === profileId || e.profile2_id === profileId) && e.analytics_level === "full");
  const more = refCount > 0 && !seenFull && hasNextPage && !isFetchingNextPage;
  useEffect(() => {
    if (more) void fetchNextPage();
  }, [more, fetchNextPage]);
  const known = list.data !== undefined && (seenFull || !hasNextPage);
  return previewAccess(profileId, refCount, known ? endpoints : undefined);
}
