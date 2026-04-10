import handlebars from "handlebars";

import { BadRequestError } from "../errors";
import { logger } from "../logger";

type SanitizationArg = {
  allowedExpressions?: (arg: string) => boolean;
};

const ALLOWED_HELPERS = new Set(["replace", "truncate", "random", "uppercase", "lowercase"]);

const isValidExpression = (expression: string, dto: SanitizationArg): boolean => {
  if (ALLOWED_HELPERS.has(expression)) {
    return true;
  }

  // Check regular allowed expressions
  return dto?.allowedExpressions?.(expression) || false;
};

/**
 * Recursively walks a Handlebars AST node and returns `null` when every path expression
 * inside it is allow-listed, or a rejection reason string otherwise.
 *
 * SECURITY: the previous implementation only inspected the top-level `body` entries and
 * ignored nested SubExpressions, BlockStatement bodies, and Hash parameters. That meant
 * a malicious template like `{{allowed (lookup . "forbidden")}}` would pass validation
 * because the top-level node was `MustacheStatement(allowed)`, even though it contained
 * a subexpression calling a disallowed helper. We now walk the entire AST.
 */
// eslint-disable-next-line @typescript-eslint/no-explicit-any
const walkNode = (node: any, dto: SanitizationArg): string | null => {
  if (!node || typeof node !== "object") return null;

  const { type } = node as { type?: string };
  switch (type) {
    case undefined:
      return null;

    case "ContentStatement":
    case "CommentStatement":
    case "StringLiteral":
    case "NumberLiteral":
    case "BooleanLiteral":
    case "NullLiteral":
    case "UndefinedLiteral":
      return null;

    case "PathExpression": {
      const original = (node as { original?: string }).original ?? "";
      if (!isValidExpression(original, dto)) {
        return `Disallowed path expression: ${original}`;
      }
      return null;
    }

    case "MustacheStatement":
    case "SubExpression": {
      // The `path` is the function/variable being referenced; params are positional args;
      // hash is the named-args block. All three may contain further subexpressions or
      // path expressions that must be validated.
      const { path, params, hash } = node as { path?: unknown; params?: unknown[]; hash?: unknown };
      const pathErr = walkNode(path, dto);
      if (pathErr) return pathErr;
      if (Array.isArray(params)) {
        for (const p of params) {
          const err = walkNode(p, dto);
          if (err) return err;
        }
      }
      if (hash) {
        const err = walkNode(hash, dto);
        if (err) return err;
      }
      return null;
    }

    case "Hash": {
      const { pairs } = node as { pairs?: unknown[] };
      if (!Array.isArray(pairs)) return null;
      for (const p of pairs) {
        const err = walkNode((p as { value?: unknown })?.value, dto);
        if (err) return err;
      }
      return null;
    }

    case "BlockStatement": {
      const { path, params, hash, program, inverse } = node as {
        path?: unknown;
        params?: unknown[];
        hash?: unknown;
        program?: unknown;
        inverse?: unknown;
      };
      const pathErr = walkNode(path, dto);
      if (pathErr) return pathErr;
      if (Array.isArray(params)) {
        for (const p of params) {
          const err = walkNode(p, dto);
          if (err) return err;
        }
      }
      if (hash) {
        const err = walkNode(hash, dto);
        if (err) return err;
      }
      if (program) {
        const err = walkNode(program, dto);
        if (err) return err;
      }
      if (inverse) {
        const err = walkNode(inverse, dto);
        if (err) return err;
      }
      return null;
    }

    case "Program": {
      const { body } = node as { body?: unknown[] };
      if (!Array.isArray(body)) return null;
      for (const child of body) {
        const err = walkNode(child, dto);
        if (err) return err;
      }
      return null;
    }

    case "DecoratorBlock":
    case "Decorator":
    case "PartialStatement":
    case "PartialBlockStatement":
      // Decorators and partials can invoke arbitrary helpers/templates. Refuse them
      // outright in security-sensitive templates — the existing allow-list does not
      // contemplate these.
      return `Disallowed Handlebars construct: ${type}`;

    default:
      return `Unknown Handlebars AST node type: ${type}`;
  }
};

export const validateHandlebarTemplate = (templateName: string, template: string, dto: SanitizationArg) => {
  const parsedAst = handlebars.parse(template);
  const rejection = walkNode(parsedAst, dto);
  if (rejection) {
    logger.error({ templateName, rejection }, "Template sanitization failed");
    throw new BadRequestError({ message: `Template sanitization failed: ${templateName} (${rejection})` });
  }
};

export const isValidHandleBarTemplate = (template: string, dto: SanitizationArg) => {
  try {
    const parsedAst = handlebars.parse(template);
    return walkNode(parsedAst, dto) === null;
  } catch {
    return false;
  }
};
