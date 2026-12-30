import type { ReactNode } from "react";

/** **bold** and `code` inside a line. Everything else stays plain text, links included: what an AI wrote is not clicked blindly. */
function inline(text: string): ReactNode[] {
  return text.split(/(\*\*[^*]+\*\*|`[^`]+`)/).map((part, i) =>
    part.startsWith("**") && part.length > 4 ? (
      <strong key={i} className="font-semibold text-fg">
        {part.slice(2, -2)}
      </strong>
    ) : part.startsWith("`") && part.length > 2 ? (
      <code key={i} className="break-words font-mono text-xs">
        {part.slice(1, -1)}
      </code>
    ) : (
      part
    ),
  );
}

const ITEM = /^\s*(?:[-*]|\d+[.)])\s+/;

/** The simple Markdown NOVA writes: paragraphs, lists, headings, bold and code. */
export function Prose({ text }: { text: string }) {
  const blocks: ReactNode[] = [];
  let lines: string[] = [];
  let items: string[] = [];
  let numbered = false;
  const flush = () => {
    if (lines.length > 0) blocks.push(<p key={blocks.length}>{inline(lines.join(" "))}</p>);
    if (items.length > 0) {
      const List = numbered ? "ol" : "ul";
      blocks.push(
        <List key={blocks.length} className={`space-y-1 pl-5 ${numbered ? "list-decimal" : "list-disc"}`}>
          {items.map((t, i) => (
            <li key={i}>{inline(t)}</li>
          ))}
        </List>,
      );
    }
    lines = [];
    items = [];
  };
  for (const line of text.split("\n")) {
    const heading = /^#{1,6}\s+(.*)$/.exec(line);
    if (heading) {
      flush();
      blocks.push(
        <h4 key={blocks.length} className="font-semibold text-heading">
          {inline(heading[1]!.replace(/\*\*/g, ""))}
        </h4>,
      );
    } else if (ITEM.test(line)) {
      const isNumber = /^\s*\d/.test(line);
      if (lines.length > 0 || (items.length > 0 && isNumber !== numbered)) flush();
      numbered = isNumber;
      items.push(line.replace(ITEM, ""));
    } else if (!line.trim()) flush();
    else if (items.length > 0) items[items.length - 1] += ` ${line.trim()}`;
    else lines.push(line.trim());
  }
  flush();
  return <div className="space-y-2 break-words text-base text-fg">{blocks}</div>;
}
