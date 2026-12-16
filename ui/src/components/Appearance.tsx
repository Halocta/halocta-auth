import { useSyncExternalStore } from "react";

type Theme = "studio" | "light" | "classic";
const key = "halocta.appearance";
const changed = "halocta-appearance";

export function savedAppearance(): Theme {
  const value = localStorage.getItem(key);
  return value === "classic" || value === "light" ? value : "studio";
}

function subscribe(notify: () => void) {
  const storage = (event: StorageEvent) => {
    if (event.key === key || event.key === null) {
      document.documentElement.dataset.appearance = savedAppearance();
      notify();
    }
  };
  window.addEventListener(changed, notify);
  window.addEventListener("storage", storage);
  return () => {
    window.removeEventListener(changed, notify);
    window.removeEventListener("storage", storage);
  };
}

export function useAppearance() {
  return useSyncExternalStore(subscribe, savedAppearance);
}

export function Appearance({english = false}: {english?: boolean}) {
  const value = useAppearance();
  return <label className="appearance-picker">
    <svg width="16" height="16" viewBox="0 0 24 24" aria-hidden="true"><circle cx="12" cy="12" r="9" stroke="currentColor" fill="none" strokeWidth="1.6"/><path d="M12 3a9 9 0 0 0 0 18z" fill="currentColor"/></svg>
    <select aria-label={english ? "Console appearance" : "控制台外观"} value={value} onChange={event => {
      const next = event.target.value;
      localStorage.setItem(key, next);
      document.documentElement.dataset.appearance = next;
      window.dispatchEvent(new Event(changed));
    }}>
      <option value="studio">{english ? "Standard" : "标准外观"}</option>
      <option value="light">{english ? "Previous light" : "上一版简洁"}</option>
      <option value="classic">{english ? "Classic" : "经典外观"}</option>
    </select>
  </label>;
}
