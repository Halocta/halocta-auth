import {CheckOutlined, CopyOutlined} from "@ant-design/icons";
import {useRef, useState} from "react";

// What an administrator has to put in: what stands between angle brackets
// in a command, and a key placeholder.
const PLACE = /(<[^>]+>|RADIUS-KEY|TACACS-KEY)/;
const SPLIT = /(<[^>]+>|RADIUS-KEY|TACACS-KEY)/g;

function Line({text}: {text: string}) {
  // A comment reads quieter; what is to be replaced is marked out.
  if (/^\s*([!#]|\/\/)/.test(text)) return <span className="code-cmt">{text}{"\n"}</span>;
  return <>{text.split(SPLIT).map((part, at) => (PLACE.test(part) ? <mark key={at}>{part}</mark> : part))}{"\n"}</>;
}

// CodeBlock is commands to paste on a device, with the one thing done with
// them: copying them. Where copying is not allowed, the commands are
// selected for copying by hand.
export function CodeBlock({title, command, english, ariaLabel}: {title: string; command: string; english: boolean; ariaLabel?: string}) {
  const tr = (zh: string, en: string) => (english ? en : zh);
  const body = useRef<HTMLPreElement>(null);
  const [state, setState] = useState<"idle" | "copied" | "byhand">("idle");
  const copy = async () => {
    try {
      await navigator.clipboard.writeText(command);
      setState("copied");
    } catch {
      const selection = window.getSelection();
      const range = document.createRange();
      if (body.current) range.selectNodeContents(body.current);
      selection?.removeAllRanges();
      if (body.current) selection?.addRange(range);
      setState("byhand");
    }
  };
  return <div className="code-block">
    <header>
      <span className="code-title">{title}</span>
      <button type="button" className="button secondary compact" onClick={copy} aria-label={ariaLabel ?? tr("复制命令", "Copy commands") + " " + title}>
        {state === "copied" ? <CheckOutlined aria-hidden="true"/> : <CopyOutlined aria-hidden="true"/>}
        {state === "copied" ? tr("已复制", "Copied") : tr("复制", "Copy")}
      </button>
    </header>
    <pre ref={body} tabIndex={0} aria-label={ariaLabel ?? title}><code>{command.split("\n").map((text, at) => <Line key={at} text={text}/>)}</code></pre>
    {state === "byhand" && <p className="code-notice" role="status">{tr("浏览器不允许自动复制：命令已选中，按 Ctrl+C 复制。", "The browser does not allow copying for you: the commands are selected — press Ctrl+C.")}</p>}
  </div>;
}
