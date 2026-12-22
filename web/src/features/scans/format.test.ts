import { describe, expect, it } from "vitest";

import { scan, job } from "../../test/scans.ts";
import {
  filesLine,
  formatBytes,
  formatDateTime,
  formatDuration,
  isUsable,
  rejectionText,
  totalFindings,
} from "./format.ts";
import { deletedText } from "./ScanDialogs.tsx";

describe("scan formatting", () => {
  it("formats sizes in binary units, as the limits are set", () => {
    expect(formatBytes(512)).toBe("512 B");
    expect(formatBytes(2048)).toBe("2 KB");
    expect(formatBytes(1.5 * 1024 ** 2)).toBe("1.5 MB");
    expect(formatBytes(300 * 1024 ** 2)).toBe("300 MB");
    expect(formatBytes(500 << 20)).toBe("500 MB");
    expect(formatBytes(1.4 * 1024 ** 3)).toBe("1.4 GB");
    expect(formatBytes(2 * 1024 ** 3)).toBe("2 GB");
  });

  it("formats durations as in the designs", () => {
    const at = (m: number) => new Date(Date.UTC(2026, 11, 19, 18, m)).toISOString();
    expect(formatDuration(at(0), at(0))).toBe("under 1 min");
    expect(formatDuration(at(0), at(6))).toBe("6 min");
    expect(formatDuration(at(0), at(72))).toBe("1 h 12 min");
    expect(formatDuration(at(0), at(120))).toBe("2 h");
  });

  it("names today's times as Today", () => {
    const now = new Date(2026, 11, 22, 12, 0);
    expect(formatDateTime(new Date(2026, 11, 22, 8, 12).toISOString(), now)).toBe("Today, 08:12");
    expect(formatDateTime(new Date(2026, 11, 19, 18, 2).toISOString(), now)).toBe(
      "19 Dec 2026, 18:02",
    );
  });

  it("counts findings only once a scan has finished", () => {
    expect(totalFindings(scan({ status: "running" }))).toBeNull();
    expect(totalFindings(scan({ status: "queued" }))).toBeNull();
    expect(
      totalFindings(scan({ status: "failed", jobs: [job({ findings: 4 }), job({ findings: 3 })] })),
    ).toBe(7);
    expect(totalFindings(scan({ status: "cancelled", jobs: [job({ findings: undefined })] }))).toBe(
      0,
    );
  });

  it("writes the file counts line", () => {
    expect(filesLine({ scanned: 4180, skipped: 31, errors: 2 })).toBe(
      "4,180 files scanned · 31 skipped · 2 with errors",
    );
  });

  it("explains every rejection reason", () => {
    expect(rejectionText("unsafe_paths")).toContain("(for example ../../etc)");
    for (const r of ["too_large", "too_many_files", "unsupported"] as const) {
      expect(rejectionText(r)).toMatch(/\. Nothing was kept\.$/);
    }
  });

  it("launches only on uploads that are not rejected or deleted", () => {
    expect(isUsable({ status: "extracting" })).toBe(true);
    expect(isUsable({ status: "rejected" })).toBe(false);
    expect(isUsable({ status: "ready", files_deleted_at: "2026-12-20T00:00:00Z" })).toBe(false);
  });

  it("summarises a code deletion", () => {
    expect(deletedText({ deleted: 4, in_use: 1 })).toBe(
      "Deleted the code of 4 uploads. 1 upload is in use by a queued or running scan and was kept.",
    );
    expect(deletedText({ deleted: 1, in_use: 0 })).toBe("Deleted the code of 1 upload.");
    expect(deletedText({ deleted: 0, in_use: 2 })).toBe(
      "No code was deleted. 2 uploads are in use by queued or running scans and were kept.",
    );
  });
});
