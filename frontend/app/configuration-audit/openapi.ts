import { check, find, list, locationName, record, text, token, type RecordAt } from "./model";

const methods = ["get", "put", "post", "delete", "options", "head", "patch", "trace"];
const responseCode = /^(?:[1-5](?:\d{2}|XX)|default)$/;

function insecureUrl(value: unknown) {
  return /^http:\/\//i.test(text(value));
}

function standaloneServers(value: unknown, owner: string): RecordAt[] {
  return list(value).map((server, index) => ({ value: record(server), location: `${owner} server ${index + 1}` }));
}

function routeLabel(path: string) {
  return path.split(/[?#]/, 1)[0].replace(/[\x00-\x1f\x7f]/g, "").slice(0, 140);
}

export function auditOpenApi(document: unknown) {
  const api = record(document);
  if (!/^3\.\d+\.\d+(?:[-+].*)?$/.test(text(api.openapi))) {
    throw new Error("Supply an OpenAPI 3 document in JSON or YAML.");
  }
  const names = record(record(api.components).securitySchemes);
  const schemes = Object.entries(names).map(([name, value], index) => ({
    location: "Security scheme " + locationName(name, String(index + 1)), value: record(value),
  }));
  const allServers = standaloneServers(api.servers, "Document");
  const operations = Object.entries(record(api.paths)).filter(([path]) => path.startsWith("/")).flatMap(([path, item]) => {
    const pathItem = record(item);
    const label = routeLabel(path);
    allServers.push(...standaloneServers(pathItem.servers, label));
    return methods.filter(method => Object.hasOwn(pathItem, method)).map(method => {
      const value = record(pathItem[method]);
      const location = `${method.toUpperCase()} ${label}`;
      allServers.push(...standaloneServers(value.servers, location));
      return { method, path, location, value, pathParameters: list(pathItem.parameters), security: Object.hasOwn(value, "security") ? value.security : api.security };
    });
  });
  const flows = schemes.filter(scheme => scheme.value.type === "oauth2");
  const opAt = (predicate: (operation: typeof operations[number]) => boolean) =>
    operations.filter(predicate).map(operation => operation.location);

  const parameterComponents = record(record(api.components).parameters);
  const parameters = operations.map(operation => {
    const declared = new Map<string, Record<string, unknown>>();
    let unresolved = false;
    for (const item of [...operation.pathParameters, ...list(operation.value.parameters)]) {
      let parameter = record(item);
      if (typeof parameter.$ref === "string") {
        const name = parameter.$ref.match(/^#\/components\/parameters\/([^/]+)$/)?.[1];
        const resolved = name && parameterComponents[name.replaceAll("~1", "/").replaceAll("~0", "~")];
        if (!resolved || record(resolved).$ref) {
          unresolved = true;
          continue;
        }
        parameter = record(resolved);
      }
      if (parameter.in === "path" && typeof parameter.name === "string") declared.set(parameter.name, parameter);
    }
    return {
      location: operation.location,
      unresolved,
      declared,
      names: [...operation.path.matchAll(/\{([^{}]+)\}/g)].map(match => match[1]),
    };
  });
  const operationCounts = new Map<string, number>();
  for (const operation of operations) {
    const id = text(operation.value.operationId);
    if (id) operationCounts.set(id, (operationCounts.get(id) ?? 0) + 1);
  }

  return [
    check("API-01", "Operation has no declared authentication requirements", "Document the intended authentication policy at the operation or document level.",
      opAt(operation => operation.security === undefined)),
    check("API-02", "Operation explicitly opts out of authentication", "Confirm the operation is intentionally public and document its access requirements.",
      opAt(operation => Array.isArray(operation.security) && operation.security.length === 0)),
    check("API-03", "Operation accepts an anonymous security alternative", "Remove the empty security alternative when authentication should be required.",
      opAt(operation => list(operation.security).some(item => item && typeof item === "object" && !Array.isArray(item) && !Object.keys(item).length))),
    check("API-04", "Operation references an undeclared security scheme", "Match security requirement names to the components.securitySchemes definitions.",
      opAt(operation => list(operation.security).some(item => Object.keys(record(item)).some(name => !Object.hasOwn(names, name))))),
    check("API-05", "Operation declares an unsupported security requirement format", "Use an array of security requirement objects.",
      opAt(operation => operation.security !== undefined && (!Array.isArray(operation.security) ||
        list(operation.security).some(item => !item || typeof item !== "object" || Array.isArray(item))))),
    check("API-06", "HTTP Basic authentication needs review", "Verify HTTPS enforcement and consider short-lived credentials where the design permits.",
      find(schemes, scheme => scheme.type === "http" && token(scheme.scheme) === "basic")),
    check("API-07", "API key is passed in a query parameter", "Use an authorization header so credentials do not travel in URLs.",
      find(schemes, scheme => scheme.type === "apiKey" && scheme.in === "query")),
    check("API-08", "Cookie-carried API key needs CSRF review", "Review CSRF protections and restrict cookie attributes for browser clients.",
      find(schemes, scheme => scheme.type === "apiKey" && scheme.in === "cookie")),
    check("API-09", "OAuth implicit flow is documented", "Use Authorization Code with PKCE for suitable clients.",
      find(flows, scheme => Object.hasOwn(record(scheme.flows), "implicit"))),
    check("API-10", "OAuth password flow is documented", "Use a flow that keeps the user's password out of API clients.",
      find(flows, scheme => Object.hasOwn(record(scheme.flows), "password"))),
    check("API-11", "OAuth endpoint uses cleartext HTTP", "Use HTTPS for authorization, token, and refresh endpoints.",
      find(flows, scheme => Object.values(record(scheme.flows)).some(flow =>
        ["authorizationUrl", "tokenUrl", "refreshUrl"].some(key => insecureUrl(record(flow)[key]))))),
    check("API-12", "OpenID discovery URL uses cleartext HTTP", "Use HTTPS for the discovery document and verify the expected issuer.",
      find(schemes, scheme => scheme.type === "openIdConnect" && insecureUrl(scheme.openIdConnectUrl))),
    check("API-13", "Declared API server uses cleartext HTTP", "Use HTTPS for externally reachable API servers.",
      find(allServers, server => insecureUrl(server.url))),
    check("API-14", "Declared API server URL contains embedded credentials", "Remove user information and store reusable credentials separately.",
      find(allServers, server => /^[a-z][a-z\d+.-]*:\/\/[^/?#]*@/i.test(text(server.url)))),
    check("API-15", "Declared API server URL has a credential-like query parameter", "Keep reusable credentials out of server URLs.",
      find(allServers, server => /[?&](?:api_key|access_token|password|refresh_token|session_id)=/i.test(text(server.url)))),
    check("API-16", "Documented TRACE operation needs review", "Review whether the method is intended and disable it where it is unnecessary.",
      opAt(operation => operation.method === "trace")),
    check("API-17", "Operation has no response definitions", "Document the response status codes clients should handle.",
      opAt(operation => !Object.keys(record(operation.value.responses)).length)),
    check("API-18", "Operation has an invalid response status key", "Use a valid HTTP status code, a class range such as 2XX, or default.",
      opAt(operation => Object.keys(record(operation.value.responses)).some(key => key !== "$ref" && !key.startsWith("x-") && !responseCode.test(key)))),
    check("API-19", "Multiple operations reuse an operationId", "Give each operation a unique ID to keep generated clients and tooling consistent.",
      opAt(operation => (operationCounts.get(text(operation.value.operationId)) ?? 0) > 1)),
    check("API-20", "Route template has an undeclared path parameter", "Declare each route parameter at the path or operation level.",
      parameters.filter(item => !item.unresolved && item.names.some(name => !item.declared.has(name))).map(item => item.location)),
    check("API-21", "Declared path parameter is missing required: true", "Mark path parameters required according to the OpenAPI specification.",
      parameters.filter(item => item.names.some(name => item.declared.has(name) && item.declared.get(name)?.required !== true)).map(item => item.location)),
  ];
}
