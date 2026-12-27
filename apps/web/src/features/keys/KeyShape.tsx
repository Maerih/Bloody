import { clsx } from "clsx";

const CUTS = 7;

/** A key, drawn. Its cuts are worked out from the key itself, so people can tell theirs apart at a glance. */
export function KeyShape({ id, cutting, className }: { id: string; cutting?: boolean; className?: string }) {
  const depth = Array<number>(CUTS).fill(0);
  for (let i = 0; i < id.length; i++) depth[i % CUTS]! += id.charCodeAt(i);
  // The lower edge of the blade, from the tip back to the head: one flat cut per depth.
  const edge = depth
    .map((d, i) => {
      const x = 90 - i * 8.2;
      const y = 22 - (d % 5) * 1.7;
      return `L${x + 1.6} ${y}L${x - 1.6} ${y}`;
    })
    .join("");
  return (
    <svg viewBox="0 0 102 34" fill="currentColor" aria-hidden className={clsx("shrink-0", cutting && "key-cut", className)}>
      <path fillRule="evenodd" d="M17 4a13 13 0 1 0 0 26a13 13 0 1 0 0-26ZM12.5 13.4a3.6 3.6 0 1 1 0 7.2a3.6 3.6 0 1 1 0-7.2Z" />
      <path d={`M28 11.5H95L100 16.5L96 22${edge}L31 22H28Z`} />
    </svg>
  );
}
