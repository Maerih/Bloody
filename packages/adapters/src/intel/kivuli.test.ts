import { describe, expect, it } from "vitest";
import { kivuliIndicatorToRecord, kivuliRef } from "./kivuli.js";
import { IndicatorRecord } from "./types.js";

const base = {
  type: "ip", value: "198.51.100.23", source: "Feodo Tracker", confidence: 90, severity: "high", malware: "QakBot", actor: null, tags: ["c2"], note: null, tlp: "amber",
  first_seen: "2026-12-01T00:00:00.123456+00:00", last_seen: "2026-12-26T00:00:00+00:00", expires_at: "2027-01-09T00:00:00+00:00",
};

describe("Kivuli connector", () => {
  it("maps an indicator and keeps Kivuli's own confidence, severity and expiry", () => {
    const r = kivuliIndicatorToRecord(base);
    expect(IndicatorRecord.safeParse(r).success).toBe(true);
    expect(r).toMatchObject({ source: "kivuli", confidence: 90, severity: "high", malware: "QakBot", tlp: "amber", expiresAt: "2027-01-09T00:00:00.000Z", tags: ["feed:Feodo Tracker", "c2"], externalRef: kivuliRef("ip", "198.51.100.23") });
  });

  it("refuses records too sensitive to share, invalid values and unknown shapes", () => {
    expect(kivuliIndicatorToRecord({ ...base, tlp: "red" })).toBe("marked too sensitive to share");
    expect(kivuliIndicatorToRecord({ ...base, tlp: "amber+strict" })).toBe("marked too sensitive to share");
    expect(kivuliIndicatorToRecord({ ...base, value: "not an address" })).toBe("invalid ip value");
    expect(kivuliIndicatorToRecord({ value: "x" })).toMatch(/^unexpected shape/);
    expect(kivuliIndicatorToRecord(null)).toMatch(/^unexpected shape/);
  });

  it("treats two spellings of one value as one indicator", () => {
    const [a, b] = ["Evil.Example", "evil.example."].map((value) => kivuliIndicatorToRecord({ ...base, type: "domain", value }));
    expect(a).toMatchObject({ value: "evil.example" });
    expect((b as { externalRef: string }).externalRef).toBe((a as { externalRef: string }).externalRef);
  });

  it("gives a long link a short, stable reference", () => {
    const url = `https://evil.example/${"a".repeat(1900)}`;
    expect(kivuliRef("url", url)).toHaveLength("kivuli:url:".length + 64);
    expect(kivuliRef("url", url)).not.toBe(kivuliRef("url", `${url}b`));
  });
});
