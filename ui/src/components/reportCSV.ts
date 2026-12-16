import { consoleFetch } from "../browserSession";

export async function downloadReportCSV(path: string, filename: string) {
  const response = await consoleFetch(path);
  const type = response.headers.get("Content-Type")?.split(";")[0].trim().toLowerCase();
  // A redirected login page may also return HTTP 200.
  if (!response.ok || type !== "text/csv") throw new Error("Report unavailable");
  const href = URL.createObjectURL(await response.blob());
  const link = document.createElement("a");
  link.href = href;
  link.download = filename;
  link.click();
  setTimeout(() => URL.revokeObjectURL(href), 1000);
}
