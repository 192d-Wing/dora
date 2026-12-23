// How the Pools page reads and changes the config. No React here, so that
// `npm test` can run it.

export interface OptionEntry {
  code: string;
  type: string;
  values: string[];
  /** The option as the server sent it, until somebody edits it. */
  raw?: Record<string, unknown>;
  readOnly?: boolean;
}


export const MULTI_VALUE_TYPES = new Set(["ip", "domain"]);

/** Types the editor can show; an option of another type is kept as it is. */
const EDITABLE_TYPES = new Set([
  "ip", "str", "domain", "bool", "u8", "u16", "u32", "i8", "i16", "i32", "b64", "hex",
]);
const NUMBER_TYPES = new Set(["u8", "u16", "u32", "i8", "i16", "i32"]);

export function extractOptions(opts: Record<string, unknown> | null | undefined): OptionEntry[] {
  const valuesMap = opts?.values as Record<string, Record<string, unknown>> | undefined;
  if (!valuesMap) return [];
  return Object.entries(valuesMap).map(([code, opt]) => {
    const list = Array.isArray(opt.value) ? opt.value : [opt.value];
    const type = typeof opt.type === "string" ? opt.type : "ip";
    const entry: OptionEntry = {
      code,
      type,
      values: list
        .filter((v) => ["string", "number", "boolean"].includes(typeof v))
        .map(String),
      raw: opt,
    };
    if (!EDITABLE_TYPES.has(type)) entry.readOnly = true;
    return entry;
  });
}

export function buildOptionsObj(entries: OptionEntry[]): Record<string, unknown> {
  const out: Record<string, unknown> = {};
  for (const entry of entries) {
    if (!entry.code) continue;
    // an option nobody edited goes back exactly as it came
    if (entry.raw) {
      out[entry.code] = entry.raw;
      continue;
    }
    const typed = entry.values.map((v) => {
      if (NUMBER_TYPES.has(entry.type)) return /^-?\d+$/.test(v) ? Number(v) : v;
      if (entry.type === "bool" && (v === "true" || v === "false")) return v === "true";
      return v;
    });
    out[entry.code] = { type: entry.type, value: typed.length === 1 ? typed[0] : typed };
  }
  return { values: out };
}

export interface PoolRow {
  name: string;
  network: string;
  rangeStart: string;
  rangeEnd: string;
  leaseDefault: string;
  leaseMin: string;
  leaseMax: string;
  serverId: string;
  probationPeriod: string;
  pingCheck: boolean;
  rangeIndex: number;
  options: OptionEntry[];
}

export interface PoolFormState {
  name: string;
  network: string;
  rangeStart: string;
  rangeEnd: string;
  leaseDefault: string;
  leaseMin: string;
  leaseMax: string;
  serverId: string;
  probationPeriod: string;
  pingCheck: boolean;
  options: OptionEntry[];
}

export const EMPTY_V4_FORM: PoolFormState = {
  name: "",
  network: "",
  rangeStart: "",
  rangeEnd: "",
  leaseDefault: "86400",
  leaseMin: "1200",
  leaseMax: "604800",
  serverId: "",
  probationPeriod: "86400",
  pingCheck: false,
  options: [],
};

export interface V6PoolRow {
  name: string;
  network: string;
  type: "range" | "pd_pool";
  rangeStart: string;
  rangeEnd: string;
  prefix: string;
  delegatedLen: string;
  leaseDefault: string;
  preferredDefault: string;
  rangeIndex: number;
  options: OptionEntry[];
}

export interface V6PoolFormState {
  name: string;
  network: string;
  type: "range" | "pd_pool";
  rangeStart: string;
  rangeEnd: string;
  prefix: string;
  delegatedLen: string;
  leaseDefault: string;
  preferredDefault: string;
  options: OptionEntry[];
}

export const EMPTY_V6_FORM: V6PoolFormState = {
  name: "",
  network: "",
  type: "range",
  rangeStart: "",
  rangeEnd: "",
  prefix: "",
  delegatedLen: "64",
  leaseDefault: "3600",
  preferredDefault: "3600",
  options: [],
};

export function extractV4Pools(doc: Record<string, unknown>): PoolRow[] {
  const rows: PoolRow[] = [];
  const v4 = doc.v4 as Record<string, unknown> | undefined;
  if (!v4) return rows;
  const networks = v4.networks as Record<string, Record<string, unknown>> | undefined;
  if (!networks) return rows;

  for (const [network, netCfg] of Object.entries(networks)) {
    const ranges = netCfg.ranges as Array<Record<string, unknown>> | undefined;
    const serverId = String(netCfg.server_id ?? "");
    const probationPeriod = String(netCfg.probation_period ?? "");
    if (!ranges || ranges.length === 0) {
      rows.push({
        name: typeof netCfg.name === "string" ? netCfg.name : "",
        network,
        rangeStart: "-",
        rangeEnd: "-",
        leaseDefault: "-",
        leaseMin: "-",
        leaseMax: "-",
        serverId,
        probationPeriod,
        pingCheck: netCfg.ping_check === true,
        rangeIndex: -1,
        options: [],
      });
      continue;
    }
    ranges.forEach((range, idx) => {
      const config = range.config as Record<string, unknown> | undefined;
      const leaseTime = config?.lease_time as Record<string, unknown> | undefined;
      const opts = range.options as Record<string, unknown> | undefined;
      rows.push({
        name: (typeof range.name === "string" && range.name) || (typeof netCfg.name === "string" && netCfg.name) || "",
        network,
        rangeStart: String(range.start ?? ""),
        rangeEnd: String(range.end ?? ""),
        leaseDefault: String(leaseTime?.default ?? ""),
        leaseMin: String(leaseTime?.min ?? ""),
        leaseMax: String(leaseTime?.max ?? ""),
        serverId,
        probationPeriod,
        pingCheck: netCfg.ping_check === true,
        rangeIndex: idx,
        options: extractOptions(opts),
      });
    });
  }
  return rows;
}

export function extractV6Pools(doc: Record<string, unknown>): V6PoolRow[] {
  const rows: V6PoolRow[] = [];
  const v6 = doc.v6 as Record<string, unknown> | undefined;
  if (!v6) return rows;
  const networks = v6.networks as Record<string, Record<string, unknown>> | undefined;
  if (!networks) return rows;

  for (const [network, netCfg] of Object.entries(networks)) {
    const ranges = netCfg.ranges as Array<Record<string, unknown>> | undefined;
    const pdPools = netCfg.pd_pools as Array<Record<string, unknown>> | undefined;

    if (ranges) {
      ranges.forEach((range, idx) => {
        const config = range.config as Record<string, unknown> | undefined;
        const leaseTime = config?.lease_time as Record<string, unknown> | undefined;
        const preferredTime = config?.preferred_time as Record<string, unknown> | undefined;
        const opts = range.options as Record<string, unknown> | undefined;
        const rangeName = (typeof range.name === "string" && range.name)
          || (typeof netCfg.name === "string" && netCfg.name) || "";
        rows.push({
          name: rangeName,
          network,
          type: "range",
          rangeStart: String(range.start ?? ""),
          rangeEnd: String(range.end ?? ""),
          prefix: "",
          delegatedLen: "",
          leaseDefault: String(leaseTime?.default ?? ""),
          preferredDefault: String(preferredTime?.default ?? ""),
          rangeIndex: idx,
          options: extractOptions(opts),
        });
      });
    }
    if (pdPools) {
      pdPools.forEach((pool, idx) => {
        const config = pool.config as Record<string, unknown> | undefined;
        const leaseTime = config?.lease_time as Record<string, unknown> | undefined;
        const preferredTime = config?.preferred_time as Record<string, unknown> | undefined;
        const opts = pool.options as Record<string, unknown> | undefined;
        const poolName = (typeof pool.name === "string" && pool.name)
          || (typeof netCfg.name === "string" && netCfg.name) || "";
        rows.push({
          name: poolName,
          network,
          type: "pd_pool",
          rangeStart: "",
          rangeEnd: "",
          prefix: String(pool.prefix ?? ""),
          delegatedLen: String(pool.delegated_len ?? ""),
          leaseDefault: String(leaseTime?.default ?? ""),
          preferredDefault: String(preferredTime?.default ?? ""),
          rangeIndex: idx,
          options: extractOptions(opts),
        });
      });
    }
    if (!ranges?.length && !pdPools?.length) {
      rows.push({
        name: typeof netCfg.name === "string" ? netCfg.name : "",
        network,
        type: "range",
        rangeStart: "-",
        rangeEnd: "-",
        prefix: "",
        delegatedLen: "",
        leaseDefault: "-",
        preferredDefault: "-",
        rangeIndex: -1,
        options: [],
      });
    }
  }
  return rows;
}

type Json = Record<string, unknown>;

/** The networks of `family` in `doc`, which are created if there are none. */
function networksOf(doc: Json, family: "v4" | "v6"): Record<string, Json> {
  const section = (doc[family] ??= {}) as Json;
  return (section.networks ??= {}) as Record<string, Json>;
}

/** Set the lifetimes in seconds. An empty field stays unset. */
function setTime(pool: Json, key: string, fields: Record<string, string>) {
  if (!fields.default) return;
  const config = (pool.config ??= {}) as Json;
  const time = (config[key] ??= {}) as Json;
  for (const [name, value] of Object.entries(fields)) {
    time[name] = value === "" ? null : Number(value);
  }
}

/** Put `pool` into `list` of the network, in the place of the one edited. */
function place(target: Json, list: string, pool: Json, index?: number) {
  const pools = (target[list] ??= []) as Json[];
  if (index === undefined) pools.push(pool);
  else pools[index] = pool;
}

function dropIfEmpty(networks: Record<string, Json>, network: string) {
  const net = networks[network];
  const lists = ["ranges", "pd_pools", "reservations"];
  if (lists.every((list) => !(net[list] as Json[] | null | undefined)?.length)) {
    delete networks[network];
  }
}

/**
 * The config with a pool added or changed. What the form doesn't show, such as
 * excluded addresses, the client class and the policy, stays as it was.
 */
export function applyV4Pool(
  doc: Json,
  form: PoolFormState,
  editNetwork?: string,
  editRangeIndex?: number
): Json {
  const clone = structuredClone(doc);
  const networks = networksOf(clone, "v4");
  const editing = editNetwork !== undefined && editRangeIndex !== undefined && editRangeIndex >= 0;
  const moved = editing && editNetwork !== form.network;

  const old = editing ? (networks[editNetwork]?.ranges as Json[])[editRangeIndex] : {};
  const range: Json = {
    ...old,
    name: form.name || null,
    start: form.rangeStart,
    end: form.rangeEnd,
    options: { ...((old.options as Json) ?? {}), ...buildOptionsObj(form.options) },
  };
  setTime(range, "lease_time", {
    default: form.leaseDefault,
    min: form.leaseMin,
    max: form.leaseMax,
  });

  // these belong to the network: don't change those of another one
  if (!networks[form.network] || (editing && !moved)) {
    const net = (networks[form.network] ??= {});
    net.probation_period = Number(form.probationPeriod) || 86400;
    net.server_id = form.serverId || null;
    net.ping_check = form.pingCheck;
  }
  const target = networks[form.network];
  place(target, "ranges", range, editing && !moved ? editRangeIndex : undefined);
  if (moved) {
    (networks[editNetwork].ranges as Json[]).splice(editRangeIndex, 1);
    dropIfEmpty(networks, editNetwork);
  }
  return clone;
}

/** The same for DHCPv6 ranges and prefix delegation pools. */
export function applyV6Pool(
  doc: Json,
  form: V6PoolFormState,
  editNetwork?: string,
  editRangeIndex?: number,
  editType?: "range" | "pd_pool"
): Json {
  const clone = structuredClone(doc);
  const networks = networksOf(clone, "v6");
  const listOf = (type?: string) => (type === "pd_pool" ? "pd_pools" : "ranges");
  const editing = editNetwork !== undefined && editRangeIndex !== undefined && editRangeIndex >= 0;
  const moved = editing && (editNetwork !== form.network || editType !== form.type);

  const old = editing ? (networks[editNetwork]?.[listOf(editType)] as Json[])[editRangeIndex] : {};
  // a range and a delegation pool have little in common, so start anew
  const pool: Json = { ...(editing && editType !== form.type ? { config: old.config } : old) };
  pool.name = form.name || null;
  if (form.type === "range") {
    pool.start = form.rangeStart;
    pool.end = form.rangeEnd;
  } else {
    pool.prefix = form.prefix;
    pool.delegated_len = Number(form.delegatedLen) || 64;
  }
  pool.options = { ...((old.options as Json) ?? {}), ...buildOptionsObj(form.options) };
  setTime(pool, "lease_time", { default: form.leaseDefault });
  setTime(pool, "preferred_time", { default: form.preferredDefault });

  const target = (networks[form.network] ??= {});
  place(target, listOf(form.type), pool, editing && !moved ? editRangeIndex : undefined);
  if (moved) {
    (networks[editNetwork][listOf(editType)] as Json[]).splice(editRangeIndex, 1);
    dropIfEmpty(networks, editNetwork);
  }
  return clone;
}

export function removeV4Pool(
  doc: Record<string, unknown>,
  network: string,
  rangeIndex: number
): Record<string, unknown> {
  const clone = structuredClone(doc);
  const networks = (clone.v4 as Record<string, unknown>)?.networks as
    Record<string, Record<string, unknown>> | undefined;
  if (!networks?.[network]) return clone;
  const net = networks[network];
  const ranges = net.ranges as Array<Record<string, unknown>> | undefined;
  if (ranges && rangeIndex >= 0) {
    ranges.splice(rangeIndex, 1);
    if (ranges.length === 0) delete net.ranges;
  }
  dropIfEmpty(networks, network);
  return clone;
}

export function removeV6Pool(
  doc: Record<string, unknown>,
  network: string,
  rangeIndex: number,
  poolType: "range" | "pd_pool"
): Record<string, unknown> {
  const clone = structuredClone(doc);
  const networks = (clone.v6 as Record<string, unknown>)?.networks as
    Record<string, Record<string, unknown>> | undefined;
  if (!networks?.[network]) return clone;
  const net = networks[network];
  const key = poolType === "pd_pool" ? "pd_pools" : "ranges";
  const arr = net[key] as Array<Record<string, unknown>> | undefined;
  if (arr && rangeIndex >= 0) {
    arr.splice(rangeIndex, 1);
    if (arr.length === 0) delete net[key];
  }
  dropIfEmpty(networks, network);
  return clone;
}

export const IPV4_RE = /^(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d\d?)$/;
export const IPV4_CIDR_RE = /^(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\/(?:[0-9]|[12]\d|3[0-2])$/;
export const IPV6_RE = /^([0-9a-fA-F]{0,4}:){2,7}[0-9a-fA-F]{0,4}$/;
export const IPV6_CIDR_RE = /^([0-9a-fA-F]{0,4}:){2,7}[0-9a-fA-F]{0,4}\/\d{1,3}$/;

export function validateIpv4(value: string): string | undefined {
  if (!value) return "Required";
  if (!IPV4_RE.test(value)) return "Enter a valid IPv4 address (e.g. 192.168.1.10)";
  return undefined;
}

export function validateIpv4Cidr(value: string): string | undefined {
  if (!value) return "Required";
  if (!IPV4_CIDR_RE.test(value)) return "Enter a valid IPv4 CIDR (e.g. 192.168.1.0/24)";
  return undefined;
}

export function validateIpv6(value: string): string | undefined {
  if (!value) return "Required";
  if (!IPV6_RE.test(value)) return "Enter a valid IPv6 address (e.g. 2001:db8:1::100)";
  return undefined;
}

export function validateIpv6Cidr(value: string): string | undefined {
  if (!value) return "Required";
  if (!IPV6_CIDR_RE.test(value)) return "Enter a valid IPv6 CIDR (e.g. 2001:db8:1::/64)";
  return undefined;
}

export function validateRangeOrder(start: string, end: string, ipRe: RegExp): string | undefined {
  if (!ipRe.test(start) || !ipRe.test(end)) return undefined;
  const toNum = ipRe === IPV4_RE ? (ip: string) => BigInt(ipv4ToNum(ip)) : ipv6ToBigInt;
  if (toNum(start) > toNum(end)) return "Range end must be greater than or equal to start";
  return undefined;
}

/** dora accepts a range outside its network, but clients can't use one. */
export function validateInNetwork(ip: string, network: string): string | undefined {
  const [base, length] = network.split("/");
  const v4 = IPV4_RE.test(ip);
  if (!length || !(v4 ? IPV4_RE.test(base) : IPV6_RE.test(ip) && IPV6_RE.test(base))) return undefined;
  const toNum = v4 ? (addr: string) => BigInt(ipv4ToNum(addr)) : ipv6ToBigInt;
  const hostBits = BigInt((v4 ? 32 : 128) - Number(length));
  return toNum(ip) >> hostBits === toNum(base) >> hostBits ? undefined : `Not in the network ${network}`;
}

export function ipv4ToNum(ip: string): number {
  const parts = ip.split(".").map(Number);
  return ((parts[0] << 24) | (parts[1] << 16) | (parts[2] << 8) | parts[3]) >>> 0;
}

export function v4RangeCapacity(start: string, end: string): number {
  if (!IPV4_RE.test(start) || !IPV4_RE.test(end)) return 0;
  return ipv4ToNum(end) - ipv4ToNum(start) + 1;
}

export function ipv6ToBigInt(ip: string): bigint {
  const [head, tail] = ip.split("::").map((part) => (part ? part.split(":") : []));
  const groups = tail ? [...head, ...new Array<string>(8 - head.length - tail.length).fill("0"), ...tail] : head;
  return groups.reduce((sum, group) => (sum << 16n) | BigInt(Number.parseInt(group || "0", 16)), 0n);
}

/** How many of the leased addresses each pool holds, by its range. */
export function countInRange(addresses: string[], start: string, end: string): number {
  const v4 = IPV4_RE.test(start);
  const toNum = (ip: string) => (v4 ? BigInt(ipv4ToNum(ip)) : ipv6ToBigInt(ip));
  if (!v4 && !IPV6_RE.test(start)) return 0;
  const [low, high] = [toNum(start), toNum(end)];
  return addresses.filter((ip) => toNum(ip) >= low && toNum(ip) <= high).length;
}

export function v6RangeCapacity(start: string, end: string): number {
  if (!IPV6_RE.test(start) || !IPV6_RE.test(end)) return 0;
  const diff = ipv6ToBigInt(end) - ipv6ToBigInt(start) + 1n;
  return diff > BigInt(Number.MAX_SAFE_INTEGER) ? Number.MAX_SAFE_INTEGER : Number(diff);
}
