import type { Report } from "./main";

const checks: Record<string, string> = {
  "Pipe to shell":
    "A download feeds a shell. Inspect the referenced script separately and verify its publisher before installing.",
  "Install hook":
    "Installation may trigger code. Check the package script and its dependencies before allowing hooks.",
  "Dynamic execution":
    "Code may be evaluated at runtime. Trace the input to this call.",
  "Encoded blob":
    "A long encoded value may be a bundled resource. Check how the program uses it.",
  "Cross-process memory":
    "This import can modify another process. Check whether that fits the program’s purpose.",
  "Memory management":
    "Ordinary memory allocation is common. Look for separate cross-process operations.",
  "Process launch":
    "The program can start another process. Check which executable it selects.",
  "Dynamic loading":
    "Code may be loaded at runtime. Check the source and integrity of the loaded module.",
  Persistence:
    "Check whether starting automatically is expected for this application.",
  "Environment filename":
    "A compiled-in .env filename may be a default. Check whether the program actually reads configuration files.",
  Path: "Check whether the tool needs access to the referenced sensitive location.",
  Webhook:
    "Confirm the destination belongs to a service you trust. A string alone does not show data was sent.",
  URL: "Verify the domain independently. A URL alone does not show a connection.",
  IP: "Identify the address owner and expected service. An address alone does not show network activity.",
  Entropy:
    "Check whether this section contains compressed resources or packaged code.",
  Network: "Confirm that network access is expected for this program.",
};
export function explain(r: Report) {
  const ranked = r.facts
    .map((f, id) => ({ id, ...f }))
    .filter((f) => f.points)
    .sort((a, b) => b.points - a.points);
  const total = ranked.reduce((sum, f) => sum + f.points, 0);
  const advice = r.truncated
    ? "Coverage is incomplete. Review skipped items before drawing conclusions."
    : r.score >= 45
      ? "Pause before running. Verify the source and investigate the strongest signals first."
      : r.score >= 15
        ? "Review the flagged capabilities against the stated purpose."
        : "Few weighted signals. Verify the publisher independently before running.";
  const drivers = ranked.map(({ id, group, points, at }) => ({
    id,
    group,
    points,
    at,
    check:
      checks[group] ??
      (group.includes("ermission")
        ? "Compare this permission with the features the app advertises."
        : "Confirm this capability is expected and inspect the cited location."),
  }));
  return { advice, drivers, total };
}

export function saveReport(name: string, contents: string) {
  const link = document.createElement("a");
  link.href = URL.createObjectURL(
    new Blob([contents], {
      type: name.endsWith(".json")
        ? "application/json"
        : "text/plain;charset=utf-8",
    }),
  );
  link.download = name;
  link.click();
  setTimeout(() => URL.revokeObjectURL(link.href), 5000);
}

export function exportEvidence(r: Report, text: boolean) {
  const { advice, drivers, total } = explain(r);
  const disclaimer =
    "Static observations only. No sample was executed. A low score cannot establish safety.";
  const name = "sentinel-" + r.sha256.slice(0, 12);
  const facts = r.facts.map((f, id) => ({ id, ...f }));
  if (!text)
    return saveReport(
      name + ".json",
      JSON.stringify(
        {
          schema: "sentinel.web/1",
          ...r,
          facts,
          advice,
          drivers,
          uncappedPoints: total,
          disclaimer,
        },
        null,
        2,
      ),
    );
  const quote = (s: string) =>
    JSON.stringify(s).replace(
      /[\u202a-\u202e\u2066-\u2069]/g,
      (c) => "\\u" + c.charCodeAt(0).toString(16),
    );
  saveReport(
    name + ".txt",
    [
      "SENTINEL / STATIC INSPECTION",
      quote(r.name),
      r.kind + " / " + r.bytes + " bytes / " + r.files + " files",
      "SHA-256 " + r.sha256,
      r.tier + " " + r.score + "/100 (" + total + " points before cap)",
      r.truncated
        ? "PARTIAL: " + r.limits.join(", ")
        : "No reported scan limits",
      advice,
      disclaimer,
      "",
      "REVIEW CHECKLIST",
      ...drivers.map(
        (d) => "#" + d.id + " " + d.group + " +" + d.points + " / " + d.check,
      ),
      "",
      "OBSERVATIONS",
      ...facts.map(
        (f) =>
          "#" +
          f.id +
          " " +
          f.group +
          " +" +
          f.points +
          " / " +
          quote(f.value) +
          " / " +
          quote(f.at),
      ),
    ].join("\n"),
  );
}
