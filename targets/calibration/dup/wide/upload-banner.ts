// M4-P-DUPDW-BANNER-TEXT: two banner builders copied from one another, outside the security and
// tenant vocabularies. The code is the same in both; only the texts and the link differ. jscpd does
// not report the pair, so the whole-repo diverged-clone pass is what reports it, as duplicated code
// that differs only in data (M4-DUPDW-*).
export function buildUploadBanner(fileName: string, visible: boolean) {
  const heading = visible ? "Your upload has finished" : "Your upload is waiting";
  return {
    heading,
    detail: `We finished reading the file ${fileName}`,
    action: { label: "Open the upload list", href: "/uploads/recent" },
    tone: "calm and informative",
  };
}

export function buildImportBanner(fileName: string, visible: boolean) {
  const heading = visible ? "Your import has finished" : "Your import is waiting";
  return {
    heading,
    detail: `We finished matching the rows in ${fileName}`,
    action: { label: "Open the import history", href: "/imports/history" },
    tone: "bright and encouraging",
  };
}
