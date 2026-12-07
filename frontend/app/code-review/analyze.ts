import { parse, type ParserPlugin } from "@babel/parser";
import { VISITOR_KEYS, type Node } from "@babel/types";

export type Language = "js" | "jsx" | "ts" | "tsx";
export type CodeFinding = {
  id: string;
  category: "Security" | "Correctness";
  title: string;
  line: number;
  column: number;
  functionName: string | null;
  remediation: string;
};

const checks = {
  "assignment-condition": ["Correctness", "Assignment in a condition", "Use a comparison if you meant to check equality. Move intentional assignments to a separate statement."],
  "async-foreach": ["Correctness", "Async callback passed to forEach", "Use a for...of loop with await for sequential work, or await Promise.all with map for independent operations."],
  "async-executor": ["Correctness", "Async Promise executor", "Use an async function directly, or keep the Promise executor synchronous when adapting a callback API."],
  "finally-return": ["Correctness", "Return inside finally can replace a result or error", "Keep cleanup in finally and return from the try or catch path after handling errors explicitly."],
  "duplicate-switch": ["Correctness", "Duplicate literal switch case", "Remove the duplicate case or correct the case value. A direct match selects the earlier case."],
  "dynamic-execution": ["Security", "Dynamic JavaScript evaluation", "Replace evaluation with explicit operations. Use a data parser for input that is intended to be data."],
  "unsafe-html": ["Security", "Raw HTML injection sink", "Render plain text with textContent or framework escaping. Use a maintained sanitizer for intentional rich HTML."],
  "tls-verification": ["Security", "TLS verification option set to false", "Enable certificate verification. Configure the trusted CA for private certificate infrastructure."],
  "weak-hash": ["Security", "Review use of a weak hash algorithm", "For security-sensitive integrity checks, use SHA-256 or stronger. Use a password KDF for password storage."],
} as const;

type CheckId = keyof typeof checks;
type Visit = { node: Node; parent: Node | null; functionName: string | null; inFinally: boolean };

function memberName(node: Node) {
  if (node.type !== "MemberExpression" && node.type !== "OptionalMemberExpression") return null;
  if (!node.computed && node.property.type === "Identifier") return node.property.name;
  return node.computed && node.property.type === "StringLiteral" ? node.property.value : null;
}

function callableName(node: Node) {
  return node.type === "Identifier" ? node.name : memberName(node);
}

function functionContext(node: Node, parent: Node | null) {
  switch (node.type) {
    case "FunctionDeclaration":
    case "FunctionExpression":
    case "ArrowFunctionExpression":
      if (node.type !== "ArrowFunctionExpression" && node.id) return node.id.name;
      return parent?.type === "VariableDeclarator" && parent.id.type === "Identifier" ? parent.id.name : "Anonymous function";
    case "ObjectMethod":
    case "ClassMethod":
    case "ClassPrivateMethod":
      if (node.key.type === "PrivateName") return node.key.id.name;
      return !node.computed && node.key.type === "Identifier" ? node.key.name : "Anonymous method";
    default:
      return null;
  }
}

function assignmentCondition(node: Node) {
  switch (node.type) {
    case "IfStatement":
    case "WhileStatement":
    case "DoWhileStatement":
    case "ForStatement":
    case "ConditionalExpression":
      return node.test?.type === "AssignmentExpression" && !node.test.extra?.parenthesized ? node.test : null;
    default:
      return null;
  }
}

function isAsyncCallback(node: Node | undefined) {
  return (node?.type === "ArrowFunctionExpression" || node?.type === "FunctionExpression") && node.async;
}

function literalValue(node: Node | null | undefined) {
  if (node?.type === "NullLiteral") return null;
  return node?.type === "StringLiteral" || node?.type === "NumericLiteral" || node?.type === "BooleanLiteral"
    ? node.value : undefined;
}

export function reviewCode(code: string, language: Language): CodeFinding[] {
  const plugins: ParserPlugin[] = [];
  if (language === "jsx" || language === "tsx") plugins.push("jsx");
  if (language === "ts" || language === "tsx") plugins.push("typescript");
  const tree = parse(code, { sourceType: "unambiguous", plugins, attachComment: false });
  const work: Visit[] = [{ node: tree, parent: null, functionName: null, inFinally: false }];
  const findings: CodeFinding[] = [];

  while (work.length) {
    const visit = work.pop()!;
    const { node } = visit;
    const entered = functionContext(node, visit.parent);
    const functionName = entered ?? visit.functionName;
    const inFinally = !entered && visit.inFinally;
    function add(id: CheckId, location: Node = node) {
      if (!location.loc) return;
      const [category, title, remediation] = checks[id];
      findings.push({ id, category, title, remediation, functionName, line: location.loc.start.line, column: location.loc.start.column + 1 });
    }

    const condition = assignmentCondition(node);
    if (condition) add("assignment-condition", condition);
    if (node.type === "ReturnStatement" && inFinally) add("finally-return");
    if (node.type === "SwitchStatement") {
      const seen = new Set<string | number | boolean | null>();
      for (const clause of node.cases) {
        const value = literalValue(clause.test);
        if (value === undefined) continue;
        if (seen.has(value)) add("duplicate-switch", clause);
        seen.add(value);
      }
    }
    if (node.type === "CallExpression" || node.type === "OptionalCallExpression" || node.type === "NewExpression") {
      const first = node.arguments[0];
      const callee = callableName(node.callee);
      if (isAsyncCallback(first)) {
        if (node.type === "NewExpression" && node.callee.type === "Identifier" && callee === "Promise") add("async-executor");
        if (node.type !== "NewExpression" && memberName(node.callee) === "forEach") add("async-foreach");
      }
      if (node.callee.type === "Identifier" && (callee === "eval" || callee === "Function")) add("dynamic-execution");
      if (callee === "createHash" && first?.type === "StringLiteral" && /^(md5|sha1)$/i.test(first.value)) add("weak-hash");
    }
    if (node.type === "ObjectProperty" && node.value.type === "BooleanLiteral" && !node.value.value) {
      const key = node.key.type === "StringLiteral" ? node.key.value : !node.computed && node.key.type === "Identifier" ? node.key.name : null;
      if (key === "rejectUnauthorized") add("tls-verification");
    }
    if (
      (node.type === "JSXAttribute" && node.name.type === "JSXIdentifier" && node.name.name === "dangerouslySetInnerHTML") ||
      (node.type === "AssignmentExpression" && ["innerHTML", "outerHTML"].includes(memberName(node.left) ?? ""))
    ) add("unsafe-html");

    const fields = node as unknown as Record<string, Node | (Node | null)[] | undefined>;
    for (const key of VISITOR_KEYS[node.type] ?? []) {
      const child = fields[key];
      for (const next of Array.isArray(child) ? child : [child]) {
        if (next) work.push({
          node: next,
          parent: node,
          functionName,
          inFinally: inFinally || (node.type === "TryStatement" && key === "finalizer"),
        });
      }
    }
  }

  return findings.sort((left, right) => left.line - right.line || left.column - right.column);
}
