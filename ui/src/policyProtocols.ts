// An ordinary condition can match either protocol. Project the numbered rule
// expression onto the two protocols, retaining the engine's AND/OR grouping.
type ProtocolExpression = { rule: number } | { and: boolean; left: ProtocolExpression; right: ProtocolExpression };

export function policyProtocols(
  rules: { field: string; values?: string[] }[],
  expression?: ProtocolExpression | null,
) {
  const mask = (i: number) => {
    const rule = rules[i];
    if (rule?.field !== "protocol" || !rule.values?.length) return 3;
    return rule.values.reduce((bits, v) => bits | ({ radius: 1, tacacs: 2 }[v.toLowerCase()] ?? 0), 0);
  };
  const visit = (node: ProtocolExpression): number => {
    if ("rule" in node) return mask(node.rule - 1);
    return node.and ? visit(node.left) & visit(node.right) : visit(node.left) | visit(node.right);
  };
  const bits = expression ? visit(expression) : rules.reduce((bits, _, i) => bits & mask(i), 3);
  // Endpoint group predicates scope the entire expression to RADIUS.
  return { radius: Boolean(bits & 1), tacacs: Boolean(bits & 2) && !rules.some(r => r.field === "endpoint_groups") };
}

type MatchRule = { field: string; values?: string[] };

// Keep the effective branch of an existing expression for the chosen protocol.
// Other conditions retain their relative order and their local rule numbers.
export function projectProtocol<T extends MatchRule>(rules: T[], expression: ProtocolExpression | null, protocol: string) {
  const conditions = rules.filter(r => r.field !== "protocol");
  const numbers = new Map(conditions.map((r, i) => [r, i + 1]));
  function project(n: ProtocolExpression): ProtocolExpression | boolean {
    if ("rule" in n) {
      const r = rules[n.rule - 1];
      return r.field === "protocol" ? !!r.values?.some(v => v.toLowerCase() === protocol) : { rule: numbers.get(r)! };
    }
    const left = project(n.left), right = project(n.right);
    if (typeof left === "boolean") return n.and ? (left && right) : (left || right);
    if (typeof right === "boolean") return n.and ? (right && left) : (right || left);
    return { and: n.and, left, right };
  }
  if (!expression) return { conditions, expression: null, impossible: rules.some(r => r.field === "protocol" && !r.values?.some(v => v.toLowerCase() === protocol)) };
  const result = project(expression);
  if (typeof result === "boolean") return { conditions: result ? [] : conditions, expression: null, impossible: !result };
  const used = new Set<number>();
  function renumber(node: ProtocolExpression, numberFor: (n: number) => number): ProtocolExpression {
    if ("rule" in node) return { rule: numberFor(node.rule) };
    return { and: node.and, left: renumber(node.left, numberFor), right: renumber(node.right, numberFor) };
  }
  renumber(result, n => { used.add(n); return n; });
  const retained = conditions.filter((_, i) => used.has(i + 1));
  const newIndex = new Map(retained.map((r, i) => [numbers.get(r)!, i + 1]));
  return { conditions: retained, expression: renumber(result, n => newIndex.get(n)!), impossible: false };
}
