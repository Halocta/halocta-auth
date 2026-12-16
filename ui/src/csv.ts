type CSVRow = { line: number; fields: string[] };

export function readCSV(value: string): { rows: CSVRow[]; errorLine?: number } {
  const rows: CSVRow[] = [];
  const text = value.replace(/^\ufeff/, "").replace(/\r\n/g, "\n");
  let fields: string[] = [], field = "";
  let state: "start" | "plain" | "quoted" | "closed" = "start";
  let line = 1, rowLine = 1;
  function endField() {
    fields.push(field);
    field = "";
  }
  for (let i = 0; i < text.length; i++) {
    const char = text[i];
    if (state === "quoted") {
      if (char === '"' && text[i + 1] === '"') { field += '"'; i++; }
      else if (char === '"') state = "closed";
      else { field += char; if (char === "\n") line++; }
      continue;
    }
    if (char === "\n") {
      if (state !== "start" || fields.length) {
        endField();
        rows.push({ line: rowLine, fields });
      }
      line++;
      rowLine = line;
      fields = [];
      state = "start";
    } else if (char === ",") {
      endField();
      state = "start";
    } else if (state === "start" && char === '"') {
      state = "quoted";
    } else if (state === "closed" || char === '"') {
      return { rows, errorLine: line };
    } else {
      field += char;
      state = "plain";
    }
  }
  if (state === "quoted") return { rows, errorLine: rowLine };
  if (state !== "start" || fields.length) {
    endField();
    rows.push({ line: rowLine, fields });
  }
  return { rows };
}
