"use client";

import {useEndpoints, type Endpoint} from "@ctrlz/api-client/hooks/endpoints.ts";
import {ComboBox, FieldError, Input, Label, ListBox} from "@heroui/react";
import {useTranslations} from "next-intl";
import {useDeferredValue, useMemo, useState} from "react";

// The Endpoint picker of Domain Test (spec p5 10.3): a field with search. The search goes to the API (`q`) because a tenant may have a few
// hundred Endpoints, and the first page of the answer is the list. The chosen Endpoint stays in the list while the search shows others, or
// the field would go blank the moment a person types. The screen owns the choice, so it can start with the only Endpoint a tenant has.

export function EndpointPicker({
  value,
  onChange,
  error,
  isDisabled,
}: {
  value: Endpoint | null;
  onChange: (endpoint: Endpoint) => void;
  /** The text of a field error, or undefined. */
  error?: string | undefined;
  isDisabled?: boolean;
}) {
  const t = useTranslations("analytics");
  const [query, setQuery] = useState("");
  // The field shows the name of what is chosen and reports it as typed text: that is not a search.
  const typed = query.trim();
  const q = useDeferredValue(value && typed === value.name ? "" : typed);
  const {endpoints, isPending} = useEndpoints({sort: "name", ...(q ? {q} : {})});

  const options = useMemo(() => {
    const list = [...endpoints];
    if (value && !list.some((e) => e.id === value.id)) list.push(value);
    return list;
  }, [endpoints, value]);

  return (
    <ComboBox
      variant="secondary"
      fullWidth
      name="endpoint"
      isDisabled={isDisabled}
      isInvalid={error !== undefined}
      items={options}
      selectedKey={value?.id ?? null}
      onSelectionChange={(key) => {
        if (key === null) return;
        const picked = options.find((e) => e.id === key);
        if (!picked) return;
        setQuery("");
        onChange(picked);
      }}
      onInputChange={setQuery}
      menuTrigger="focus"
      allowsEmptyCollection
    >
      <Label>{t("domainTest.form.endpoint")}</Label>
      <ComboBox.InputGroup>
        <Input placeholder={t("domainTest.form.endpointSearch")} />
        <ComboBox.Trigger />
      </ComboBox.InputGroup>
      <FieldError>{error}</FieldError>
      <ComboBox.Popover>
        <ListBox renderEmptyState={() => <span className="text-muted p-2 text-sm">{isPending ? t("domainTest.form.endpointLoading") : t("domainTest.form.endpointNone")}</span>}>
          {(item: Endpoint) => (
            <ListBox.Item id={item.id} textValue={item.name}>
              {item.name}
              <ListBox.ItemIndicator />
            </ListBox.Item>
          )}
        </ListBox>
      </ComboBox.Popover>
    </ComboBox>
  );
}
