import type { IndicatorType } from "@bloody/contracts";

const IPV4 = /^(25[0-5]|2[0-4]\d|1?\d?\d)(\.(25[0-5]|2[0-4]\d|1?\d?\d)){3}$/;
const IPV6 = /^[0-9a-f:]+$/i;
const VALIDATORS: Record<IndicatorType, (v: string) => boolean> = {
  ip: (v) => IPV4.test(v) || (v.includes(":") && IPV6.test(v)),
  domain: (v) => /^(?=.{1,253}$)([a-z0-9-]{1,63}\.)+[a-z]{2,63}$/i.test(v),
  url: (v) => {
    try {
      const u = new URL(v);
      return u.protocol === "http:" || u.protocol === "https:";
    } catch {
      return false;
    }
  },
  sha256: (v) => /^[0-9a-f]{64}$/i.test(v),
  sha1: (v) => /^[0-9a-f]{40}$/i.test(v),
  md5: (v) => /^[0-9a-f]{32}$/i.test(v),
  email: (v) => /^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(v),
  cve: (v) => /^CVE-\d{4}-\d{4,}$/i.test(v),
  ja3: (v) => /^[0-9a-f]{32}$/i.test(v),
  user_agent: (v) => v.length >= 3,
};

/** Infer the indicator type from a pasted value (analyst convenience; editable). */
export function inferIndicatorType(value: string): IndicatorType | null {
  const v = value.trim();
  for (const t of ["sha256", "sha1", "md5", "cve", "url", "email", "ip", "domain"] as IndicatorType[]) if (VALIDATORS[t](v)) return t;
  return null;
}

export function validateIndicator(type: IndicatorType, value: string): string | null {
  const v = value.trim();
  if (!v) return "Enter the indicator value";
  if (v.length > 2048) return "Value is too long";
  return VALIDATORS[type](v) ? null : `Not a valid ${type.replace("_", " ")}`;
}
