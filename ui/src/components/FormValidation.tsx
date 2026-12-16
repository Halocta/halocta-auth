import { useId, useLayoutEffect, useState } from "react";

type Issues = Record<string, string | false | undefined>;

export function useFieldValidation(getIssues: () => Issues) {
  const id = useId();
  const [attempt, setAttempt] = useState<{scope: HTMLElement; field: string} | null>(null);
  const issues = attempt ? getIssues() : {};

  useLayoutEffect(() => {
    if (!attempt) return;
    const field = attempt.scope.querySelector<HTMLElement>(`[name="${CSS.escape(attempt.field)}"]`);
    if (!field) return;
    for (let parent = field.parentElement; parent && parent !== attempt.scope; parent = parent.parentElement) {
      if (parent instanceof HTMLDetailsElement) parent.open = true;
    }
    field.focus();
  }, [attempt]);

  return {
    check(scope: HTMLElement) {
      const issues = getIssues();
      const first = Object.keys(issues).find(name => issues[name]);
      setAttempt(first ? {scope, field: first} : null);
      return !first && (!(scope instanceof HTMLFormElement) || scope.reportValidity());
    },
    reset() { setAttempt(null); },
    field(name: string, description?: string) {
      return {
        name,
        "aria-invalid": issues[name] ? true : undefined,
        "aria-describedby": [description, issues[name] && `${id}-${name}`].filter(Boolean).join(" ") || undefined,
      };
    },
    error(name: string) {
      return issues[name] ? <small className="field-error" id={`${id}-${name}`}>{issues[name]}</small> : null;
    },
  };
}
