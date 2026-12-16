import { sessionKey } from "../browserSession";
import { useId, useLayoutEffect, useRef, useState } from "react";
import { useModalDialog } from "./useModalDialog";
import { SessionExpiryNotice } from "./SessionExpiryNotice";

// Configuration drafts can contain vendor attributes. Keep them in this tab's
// memory and bind their lifetime to the signed-in session.
type Entry = { base: string; value: unknown };
const drafts = new Map<string, Entry>();
let session: string | null = null;

function warnReload(event: BeforeUnloadEvent) {
  event.preventDefault();
  event.returnValue = "";
}

function syncWarning() {
  if (drafts.size) window.addEventListener("beforeunload", warnReload);
  else window.removeEventListener("beforeunload", warnReload);
}

export function clearFormDrafts() {
  drafts.clear();
  session = null;
  syncWarning();
}

export function useFormDraft<T>(
  scope: string, name: string | null, value: T, ready: boolean,
  restore: (data: T) => void, serverVersion?: string,
) {
  const key = JSON.stringify([scope, name]);
  const snapshot = JSON.stringify(value);
  const original = useRef<string>();
  const base = useRef<string>();
  const restoringFrom = useRef<string>();
  const finished = useRef(false);
  const [confirming, setConfirming] = useState(false);
  const [restored, setRestored] = useState(false);
  const [conflict, setConflict] = useState<Entry>();
  const token = localStorage.getItem(sessionKey);

  useLayoutEffect(() => {
    if (!ready || finished.current || !token) return;
    if (token !== session) {
      clearFormDrafts();
      session = token;
    }
    if (original.current === undefined) {
      original.current = snapshot;
      base.current = serverVersion ?? snapshot;
      const saved = drafts.get(key);
      if (saved) {
        // A second layout effect can run before React applies restored values.
        // Keep the stored draft until that render or an explicit decision.
        restoringFrom.current = snapshot;
        if (saved.base !== base.current) setConflict(saved);
        else {
          restore(saved.value as T);
          setRestored(true);
        }
        return;
      }
    }
    if (conflict || restoringFrom.current === snapshot) return;
    restoringFrom.current = undefined;
    if (snapshot === original.current) drafts.delete(key);
    else drafts.set(key, { base: base.current!, value });
    syncWarning();
  }, [key, snapshot, ready, token, conflict, serverVersion]);

  const dirty = ready && original.current !== undefined && snapshot !== original.current;
  function forget() {
    finished.current = true;
    drafts.delete(key);
    syncWarning();
  }

  return {
    blocked: !!conflict,
    forget,
    requestClose(close: () => void) {
      if (dirty || conflict) setConfirming(true);
      else close();
    },
    controls: {
      confirming, restored: restored && dirty, conflict: !!conflict,
      stay: () => setConfirming(false),
      discard: forget,
      useCurrent() {
        drafts.delete(key);
        syncWarning();
        restoringFrom.current = undefined;
        setConflict(undefined);
      },
      useSaved() {
        if (!conflict) return;
        restore(conflict.value as T);
        setRestored(true);
        restoringFrom.current = undefined;
        setConflict(undefined);
      },
    },
  };
}

type NoticeProps = {
  state: ReturnType<typeof useFormDraft>["controls"];
  close(): void;
  english: boolean;
};

export function DraftNotice({ state, close, english }: NoticeProps) {
  return <>
    <SessionExpiryNotice english={english}/>
    <DraftState state={state} close={close} english={english}/>
  </>;
}

function DraftState({ state, close, english }: NoticeProps) {
  const tr = (zh: string, en: string) => english ? en : zh;
  if (state.confirming) return <DraftDecision state={state} close={close} english={english} />;
  if (state.conflict) return <div className="draft-notice" role="alert">
    <span>{tr("离开期间对象已更新。当前显示最新配置。", "This object changed while you were away. Its current configuration is shown.")}</span>
    <button type="button" className="link-button" onClick={state.useSaved}>{tr("载入草稿并核对", "Load draft for review")}</button>
    <button type="button" className="link-button" onClick={state.useCurrent}>{tr("使用最新配置", "Use current configuration")}</button>
  </div>;
  if (!state.restored) return null;
  return <p className="draft-notice" role="status">
    {tr("已恢复本标签页的草稿，修改仍待保存。", "Draft restored in this tab. Changes are pending.")}
  </p>;
}

function DraftDecision({ state, close, english }: NoticeProps) {
  const dialog = useModalDialog();
  const title = useId();
  const tr = (zh: string, en: string) => english ? en : zh;
  return <dialog ref={dialog} aria-labelledby={title} className="draft-decision"
    onCancel={event => { event.preventDefault(); state.stay(); }}>
    <h2 id={title}>{tr("如何处理未保存的修改？", "What would you like to do with your changes?")}</h2>
    <p>{tr("保留草稿后，可在当前标签页重新打开同一表单继续编辑。刷新或退出登录会清除草稿。",
      "Keep the draft to continue in this tab when you reopen the same form. Reloading or signing out clears drafts.")}</p>
    <div>
      <button type="button" className="button secondary" onClick={state.stay}>{tr("继续编辑", "Continue editing")}</button>
      <button type="button" className="button primary" onClick={close}>{tr("保留草稿并关闭", "Keep draft and close")}</button>
      <button type="button" className="link-button" onClick={() => { state.discard(); close(); }}>{tr("放弃修改", "Discard changes")}</button>
    </div>
  </dialog>;
}
