import { check, find, list, locationName, record, text, token, type RecordAt } from "./model";

const wildcard = new Set(["", "*", "0.0.0.0", "::", "[::]"]);
const adminPorts = new Set(["2375", "2376", "6443", "10250"]);

function ports(value: unknown) {
  return list(value).map(port => {
    if (port && typeof port === "object") return { address: text(record(port).host_ip), target: text(record(port).target) };
    const fields = text(port).split("/");
    const segments = fields[0].split(":");
    return { address: segments.length > 2 ? segments.slice(0, -2).join(":") : "", target: segments.at(-1) ?? "" };
  }).filter(port => /^\d+(?:-\d+)?$/.test(port.target));
}

function configuredCaps(value: unknown, capability: string) {
  return list(value).some(item => token(item).replace(/^cap_/, "") === capability);
}

export function auditCompose(document: unknown) {
  const services: RecordAt[] = Object.entries(record(record(document).services)).map(([name, value], index) => ({
    location: "Service " + locationName(name, "#" + (index + 1)),
    value: record(value),
  }));
  if (!services.length) throw new Error("Supply a Compose file with a services mapping.");

  return [
    check("NET-COMPOSE-01", "Published port uses a wildcard or default bind", "Bind local-only ports to loopback or control access with a reviewed network policy.",
      find(services, service => ports(service.ports).some(port => wildcard.has(port.address)))),
    check("NET-COMPOSE-02", "Management service port has a broad bind", "Keep the management listener on a private interface and restrict callers.",
      find(services, service => ports(service.ports).some(port => wildcard.has(port.address) && adminPorts.has(port.target)))),
    check("NET-COMPOSE-03", "Service shares the host network", "Use an isolated container network and publish only required ports.",
      find(services, service => token(service.network_mode) === "host")),
    check("NET-COMPOSE-04", "Service shares the host PID namespace", "Use a private process namespace.",
      find(services, service => token(service.pid) === "host")),
    check("NET-COMPOSE-05", "Service shares the host IPC namespace", "Keep IPC isolated unless the workload has a reviewed requirement.",
      find(services, service => token(service.ipc) === "host")),
    check("NET-COMPOSE-06", "Privileged service", "Disable privileged mode and grant only necessary capabilities.",
      find(services, service => service.privileged === true)),
    check("NET-COMPOSE-07", "Service explicitly adds all capabilities", "Drop unnecessary capabilities and allowlist the capabilities the service requires.",
      find(services, service => configuredCaps(service.cap_add, "all"))),
    check("NET-COMPOSE-08", "Service adds SYS_ADMIN", "Remove broad administrative capability where possible.",
      find(services, service => configuredCaps(service.cap_add, "sys_admin"))),
    check("NET-COMPOSE-09", "Service adds NET_ADMIN", "Keep changes to network configuration in a narrowly scoped service.",
      find(services, service => configuredCaps(service.cap_add, "net_admin"))),
    check("NET-COMPOSE-10", "Docker socket mounted into a service", "Replace direct Docker socket access with an interface that enforces authorization.",
      find(services, service => list(service.volumes).some(mount => {
        const paths = typeof mount === "string" ? mount.split(":").slice(0, 2) : [text(record(mount).source), text(record(mount).target)];
        return paths.some(path => path === "/var/run/docker.sock" || path === "/run/docker.sock");
      }))),
  ];
}

function sourcesUnrestricted(rules: unknown, key: "from" | "to") {
  return list(rules).some(rule => rule && typeof rule === "object" && !Array.isArray(rule) && !list(record(rule)[key]).length);
}

export function auditKubernetes(documents: unknown[]) {
  const objects = documents.flatMap(document => record(document).kind === "List" ? list(record(document).items) : [document]);
  const resources: RecordAt[] = objects.filter(document => text(record(document).kind)).map((document, index) => {
    const value = record(document);
    return { location: locationName(value.kind, "Resource") + " " + locationName(record(value.metadata).name, "#" + (index + 1)), value };
  });
  if (!resources.length) throw new Error("Supply Kubernetes YAML or JSON with resource kinds.");
  const services = resources.filter(item => item.value.kind === "Service").map(item => ({ ...item, value: record(item.value.spec) }));
  const policies = resources.filter(item => item.value.kind === "NetworkPolicy").map(item => ({ ...item, value: record(item.value.spec) }));
  const pods = resources.flatMap(item => {
    const spec = record(item.value.spec);
    const template = item.value.kind === "CronJob" ? record(record(spec.jobTemplate).spec).template : spec.template;
    const pod = item.value.kind === "Pod" ? spec : record(record(template).spec);
    return Object.keys(pod).length ? [{ ...item, value: pod }] : [];
  });
  const containers = (pod: Record<string, unknown>) => [...list(pod.containers), ...list(pod.initContainers)].map(record);

  return [
    check("NET-K8S-01", "LoadBalancer service needs exposure review", "Check the load balancer scheme and restrict access to the intended networks.",
      find(services, service => service.type === "LoadBalancer")),
    check("NET-K8S-02", "NodePort service publishes through worker nodes", "Check node firewall rules and use ClusterIP when node-level exposure is unnecessary.",
      find(services, service => service.type === "NodePort")),
    check("NET-K8S-03", "Service declares external IP addresses", "Review address ownership and whether ingress is authorized for each address.",
      find(services, service => list(service.externalIPs).length > 0)),
    check("NET-K8S-04", "Pod shares the node network", "Use the pod network unless host networking is required and reviewed.",
      find(pods, pod => pod.hostNetwork === true)),
    check("NET-K8S-05", "Container declares hostPort", "Prefer a Service and review the scope of any required host port.",
      find(pods, pod => containers(pod).some(container => list(container.ports).some(port => Number(record(port).hostPort) > 0)))),
    check("NET-K8S-06", "Container explicitly allows privilege escalation", "Set allowPrivilegeEscalation to false for workloads that do not need it.",
      find(pods, pod => containers(pod).some(container => record(container.securityContext).allowPrivilegeEscalation === true))),
    check("NET-K8S-07", "NetworkPolicy ingress rule has unrestricted sources", "Specify trusted pod, namespace, or IP selectors in the ingress rule.",
      find(policies, policy => sourcesUnrestricted(policy.ingress, "from"))),
    check("NET-K8S-08", "NetworkPolicy egress rule has unrestricted destinations", "Specify only the destinations the selected pods need.",
      find(policies, policy => sourcesUnrestricted(policy.egress, "to"))),
  ];
}
