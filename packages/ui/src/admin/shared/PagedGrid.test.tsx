import {NextIntlClientProvider} from "next-intl";
import {renderToString} from "react-dom/server";
import {describe, expect, it} from "vitest";

import adminEn from "../../../../i18n/messages/en/admin.json";
import commonEn from "../../../../i18n/messages/en/common.json";
import errorsEn from "../../../../i18n/messages/en/errors.json";
import feedbackEn from "../../../../i18n/messages/en/feedback.json";
import {PagedGrid} from "./PagedGrid.tsx";

type Row = {id: string};

const render = (props: {isPending?: boolean; isBusy?: boolean; error?: unknown}) =>
  renderToString(
    <NextIntlClientProvider locale="en" messages={{admin: adminEn, common: commonEn, errors: errorsEn, feedback: feedbackEn}}>
      <PagedGrid<Row>
        label="Rows"
        columns={[{id: "id", header: "Id", isRowHeader: true, cell: (row: Row) => row.id}]}
        rows={[]}
        getRowId={(row) => row.id}
        isPending={props.isPending ?? false}
        error={props.error ?? null}
        onRetry={() => undefined}
        hasNextPage={false}
        isFetchingNextPage={false}
        fetchNextPage={() => undefined}
        empty={{title: "Nothing here"}}
        isBusy={props.isBusy}
      />
    </NextIntlClientProvider>,
  );

describe("PagedGrid states with no rows", () => {
  it("says the list is empty when the answer is in", () => {
    const html = render({});
    expect(html).toContain('data-testid="grid-empty"');
    expect(html).not.toContain('data-testid="grid-loading"');
  });

  it("says loading, not empty, while the rows on show are a placeholder of an earlier search or filter (AD-r2-1)", () => {
    const html = render({isBusy: true});
    expect(html).toContain('data-testid="grid-loading"');
    expect(html).toContain('role="status"');
    expect(html).not.toContain('data-testid="grid-empty"');
    expect(html).not.toContain("Nothing here");
  });

  it("still shows a failed first page as the error, busy or not", () => {
    const html = render({isBusy: true, error: new Error("x")});
    expect(html).not.toContain('data-testid="grid-loading"');
    expect(html).not.toContain('data-testid="grid-empty"');
  });
});
