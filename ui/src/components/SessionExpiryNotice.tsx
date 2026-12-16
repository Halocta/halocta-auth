import { createContext, useContext, useEffect, useState, type ReactNode } from "react";

type SessionTimes = { expires_at?: string; server_time?: string };

// Only compare timestamps from the same clock. A local NTP or manual
// clock adjustment must not hide the warning or expire it early.
export function consoleDeadline(me: SessionTimes) {
  const remaining = Date.parse(me.expires_at ?? "") - Date.parse(me.server_time ?? "");
  return Number.isFinite(remaining) ? performance.now() + remaining : null;
}

const SessionMinutes = createContext<number | null>(null);
const minute = 60000;

export function SessionClock({ deadline, children }: { deadline: number | null; children: ReactNode }) {
  const [minutes, setMinutes] = useState<number | null>(null);
  useEffect(() => {
    let timer: number | undefined;
    function schedule() {
      window.clearTimeout(timer);
      if (deadline === null) {
        setMinutes(null);
        return;
      }
      const left = deadline - performance.now();
      const remaining = Math.max(0, Math.ceil(left / minute));
      setMinutes(remaining > 5 ? null : remaining);
      if (left > 0) {
        const next = left - Math.min(5, remaining - 1) * minute;
        timer = window.setTimeout(schedule, Math.min(next, 2147483647));
      }
    }
    schedule();
    document.addEventListener("visibilitychange", schedule);
    return () => {
      window.clearTimeout(timer);
      document.removeEventListener("visibilitychange", schedule);
    };
  }, [deadline]);
  return <SessionMinutes.Provider value={minutes}>{children}</SessionMinutes.Provider>;
}

export function SessionExpiryNotice({ english }: { english: boolean }) {
  const minutes = useContext(SessionMinutes);
  if (minutes === null) return null;
  const message = minutes === 0
    ? (english ? "Your console session may have expired. Check your sign-in before proceeding." : "管理台登录可能已到期，请先确认登录状态。")
    : english
      ? "Your console session ends within " + minutes + (minutes === 1 ? " minute." : " minutes.") + " Save your changes."
      : "管理台登录将在 " + minutes + " 分钟内到期，请及时保存修改。";
  return <p className="console-expiry" role="status">{message}</p>;
}
