import type { CustomExtension, IssueExtensions } from "../types/crypto";

/** What the "More extensions" section of the issuance forms holds, as typed. */
export interface IssueForm {
  /** Alternative names that may contain commas (upn:, otherName:, dirName:), one per line. */
  otherNames: string;
  permitted: string;
  excluded: string;
  policies: string;
  mustStaple: boolean;
  custom: CustomExtension[];
}

export const emptyIssueForm = (): IssueForm => ({ otherNames: "", permitted: "", excluded: "", policies: "", mustStaple: false, custom: [] });

/** One item per line; commas belong to the item (a directory name has them). */
export const lines = (text: string) =>
  text
    .split("\n")
    .map((x) => x.trim())
    .filter(Boolean);

/** The engine's form. Name constraints are only sent for a CA certificate, where they are shown. */
export const toExtensions = (form: IssueForm, isCa: boolean): IssueExtensions => ({
  permitted_names: isCa ? lines(form.permitted) : [],
  excluded_names: isCa ? lines(form.excluded) : [],
  policies: lines(form.policies),
  must_staple: form.mustStaple && !isCa,
  custom: form.custom.filter((c) => c.oid.trim() || c.der_hex.trim()),
});

export const fromExtensions = (extra: IssueExtensions | undefined, otherNames: string[] = []): IssueForm => ({
  otherNames: otherNames.join("\n"),
  permitted: (extra?.permitted_names ?? []).join("\n"),
  excluded: (extra?.excluded_names ?? []).join("\n"),
  policies: (extra?.policies ?? []).join("\n"),
  mustStaple: !!extra?.must_staple,
  custom: (extra?.custom ?? []).map((c) => ({ ...c })),
});

/** How many settings of the section are filled in, to show while it is folded. */
export const issueFormCount = (form: IssueForm, isCa: boolean) =>
  lines(form.otherNames).length +
  (isCa ? lines(form.permitted).length + lines(form.excluded).length : 0) +
  lines(form.policies).length +
  (form.mustStaple && !isCa ? 1 : 0) +
  form.custom.filter((c) => c.oid.trim() || c.der_hex.trim()).length;
