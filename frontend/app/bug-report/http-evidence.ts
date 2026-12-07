type Observation = { id: string; text: string };

type ResponseReview = {
  status: number | null;
  observations: Observation[];
};

export function reviewHttpResponse(raw: string): ResponseReview {
  const [head] = raw.trimStart().split(/\r?\n[ \t]*\r?\n/, 1);
  const lines = head.trimEnd().split(/\r?\n/);
  const statusLine = lines[0].match(/^HTTP\/\d+(?:\.\d+)?\s+([1-5]\d{2})(?:\s|$)/i);
  const status = statusLine ? Number(statusLine[1]) : null;
  const headers = new Map<string, string[]>();

  for (const line of lines.slice(statusLine ? 1 : 0)) {
    const field = line.match(/^([!#$%&'*+.^_`|~\w-]+):[ \t]*(.*)$/);
    if (!field) throw new Error("Paste one HTTP response header block, with one header per line.");
    const name = field[1].toLowerCase();
    const values = headers.get(name) ?? [];
    values.push(field[2].trim());
    headers.set(name, values);
  }
  if (!headers.size) throw new Error("Include at least one response header.");

  const observations: Observation[] = [];
  const observe = (id: string, text: string) => observations.push({ id, text });
  const hsts = headers.get("strict-transport-security")?.[0];
  if (hsts === undefined) {
    observe("hsts-absent", "Strict-Transport-Security is absent from the supplied headers.");
  } else {
    const maxAge = hsts.match(/(?:^|;)\s*max-age\s*=\s*(?:"(\d+)"|(\d+))\s*(?:;|$)/i);
    if (!maxAge) observe("hsts-invalid", "Strict-Transport-Security lacks a numeric max-age directive.");
    else if (Number(maxAge[1] ?? maxAge[2]) === 0) observe("hsts-disabled", "Strict-Transport-Security declares max-age=0.");
  }
  if (!headers.get("x-content-type-options")?.some(value => value.toLowerCase() === "nosniff")) {
    observe("nosniff-absent", "X-Content-Type-Options: nosniff is absent from the supplied headers.");
  }
  if (headers.get("content-type")?.some(value => /^text\/html(?:;|$)/i.test(value))) {
    const hasFrameAncestors = headers.get("content-security-policy")?.some(value =>
      /(?:^|[;,])\s*frame-ancestors\s+[^;,\s]+/i.test(value)
    );
    const frameOptions = headers.get("x-frame-options");
    if (!hasFrameAncestors && !(frameOptions?.length === 1 && /^(deny|sameorigin)$/i.test(frameOptions[0]))) {
      observe("framing-policy", "The HTML response shows neither CSP frame-ancestors nor a recognized X-Frame-Options value.");
    }
  }

  const cookies = (headers.get("set-cookie") ?? []).filter(value => /^[^;=]+=[^\n]*/.test(value));
  const insecureSameSite = cookies.some(cookie => {
    const attributes = cookie.split(";").slice(1).map(attribute => attribute.trim());
    return attributes.some(attribute => /^samesite\s*=\s*none$/i.test(attribute))
      && !attributes.some(attribute => /^secure\s*(?:=|$)/i.test(attribute));
  });
  if (insecureSameSite) observe("insecure-samesite", "A Set-Cookie field declares SameSite=None without Secure.");
  const cache = (headers.get("cache-control") ?? [])
    .flatMap(value => value.split(",").map(directive => directive.split("=")[0].trim().toLowerCase()));
  if (cookies.length && cache.some(value => value === "public" || value === "s-maxage")
      && !cache.some(value => value === "private" || value === "no-store")) {
    observe("cookie-shared-cache", "The response sets a cookie and declares public or s-maxage caching.");
  }

  return { status, observations };
}

export function summarizeHttpEvidence(first: ResponseReview, second?: ResponseReview) {
  const describe = (label: string, review: ResponseReview) => {
    const status = review.status === null ? "Status line not supplied." : `HTTP status ${review.status}.`;
    return [`${label}: ${status}`, ...review.observations.map(item => "- " + item.text)].join("\n");
  };
  if (!second) return describe("Supplied response", first);
  const firstIds = new Set(first.observations.map(item => item.id));
  const secondIds = new Set(second.observations.map(item => item.id));
  const changes = [
    ...second.observations.filter(item => !firstIds.has(item.id)).map(item => "- Newly observed: " + item.text),
    ...first.observations.filter(item => !secondIds.has(item.id)).map(item => "- Seen only in the first response: " + item.text),
  ];
  return [
    describe("First response", first),
    describe("Second response", second),
    ["Comparison", ...(changes.length ? changes : ["- The checked header observations match."])].join("\n"),
  ].join("\n\n");
}
