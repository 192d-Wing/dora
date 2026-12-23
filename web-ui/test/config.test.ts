import assert from "node:assert/strict";
import { test } from "node:test";
import { formatClientId } from "../src/utils/clientId.ts";
import {
  applyV4Pool,
  applyV6Pool,
  countInRange,
  extractV4Pools,
  extractV6Pools,
  ipv6ToBigInt,
  validateInNetwork,
  validateRangeOrder,
  IPV4_RE,
  IPV6_RE,
} from "../src/pools.ts";

// as `GET /v1/config` returns it
const doc = () => ({
  v4: {
    networks: {
      "10.0.0.0/24": {
        server_id: "10.0.0.1",
        probation_period: 600,
        ping_check: true,
        ranges: [
          {
            name: null,
            start: "10.0.0.9",
            end: "10.0.0.100",
            class: "phones",
            policy: "voice",
            except: ["10.0.0.50"],
            config: { lease_time: { default: 3600, min: null, max: 7200 } },
            options: {
              values: {
                "3": { type: "ip", value: ["10.0.0.1"] },
                "26": { type: "u16", value: 1400 },
                "43": { type: "sub_option", value: { "1": { type: "str", value: "x" } } },
              },
            },
          },
        ],
        reservations: [{ ip: "10.0.0.5" }],
      },
      "10.1.0.0/24": { server_id: "10.1.0.1", ranges: null, reservations: [] },
    },
  },
  v6: {
    networks: {
      "2001:db8::/64": {
        ranges: [
          { name: null, start: "2001:db8::1", end: "2001:db8::9", except: ["2001:db8::5"], config: null, options: { values: {} } },
          { name: "b", start: "2001:db8::a", end: "2001:db8::f", except: [], config: null, options: { values: {} } },
        ],
      },
    },
  },
});

// what the page puts in the form for the first pool
const v4Form = (changes = {}) => {
  const [row] = extractV4Pools(doc());
  return { ...row, ...changes };
};

test("saving a v4 pool without a change changes nothing", () => {
  assert.deepEqual(applyV4Pool(doc(), v4Form(), "10.0.0.0/24", 0), doc());
});

test("editing a v4 pool changes only what was edited", () => {
  const out: any = applyV4Pool(doc(), v4Form({ rangeEnd: "10.0.0.90" }), "10.0.0.0/24", 0);
  const expected = doc();
  expected.v4.networks["10.0.0.0/24"].ranges[0].end = "10.0.0.90";
  assert.deepEqual(out, expected);
});

test("moving a v4 pool keeps its exclusions and leaves the other network's settings alone", () => {
  const out: any = applyV4Pool(doc(), v4Form({ network: "10.1.0.0/24" }), "10.0.0.0/24", 0);
  assert.equal(out.v4.networks["10.1.0.0/24"].server_id, "10.1.0.1");
  assert.deepEqual(out.v4.networks["10.1.0.0/24"].ranges[0].except, ["10.0.0.50"]);
  // it still has a reservation
  assert.deepEqual(out.v4.networks["10.0.0.0/24"].ranges, []);
});

test("an edited option is written with its type", () => {
  const options = [{ code: "26", type: "u16", values: ["1500"] }];
  const out: any = applyV4Pool(doc(), v4Form({ options }), "10.0.0.0/24", 0);
  assert.deepEqual(out.v4.networks["10.0.0.0/24"].ranges[0].options.values, {
    "26": { type: "u16", value: 1500 },
  });
});

test("saving a v6 pool without a change changes nothing", () => {
  const [row] = extractV6Pools(doc());
  assert.deepEqual(applyV6Pool(doc(), row, row.network, 0, "range"), doc());
});

test("addresses are compared as numbers", () => {
  assert.equal(validateRangeOrder("10.0.0.9", "10.0.0.100", IPV4_RE), undefined);
  assert.ok(validateRangeOrder("10.0.0.100", "10.0.0.9", IPV4_RE));
  assert.equal(validateRangeOrder("2001:db8::9", "2001:db8::10", IPV6_RE), undefined);
  assert.equal(ipv6ToBigInt("::1"), 1n);
  assert.equal(ipv6ToBigInt("1::"), 1n << 112n);
  assert.equal(ipv6ToBigInt("0:0:0:0:0:0:1:2"), 65538n);
  assert.equal(countInRange(["10.0.0.9", "10.0.0.20", "10.0.0.101"], "10.0.0.9", "10.0.0.100"), 2);
});

test("client identifiers of reserved addresses are readable", () => {
  const key = "0072657365727665642061646472657373";
  assert.equal(formatClientId(key + "0006" + "020000000020"), "02:00:00:00:00:20 (reserved)");
  assert.equal(formatClientId(key + "0002" + "0102" + "5204"), "0102 (reserved, by option 82)");
  assert.equal(formatClientId("020000000051"), "020000000051");
  assert.equal(formatClientId(undefined), "-");
});

test("a range has to be in its network", () => {
  assert.equal(validateInNetwork("10.0.0.255", "10.0.0.0/24"), undefined);
  assert.ok(validateInNetwork("10.0.1.0", "10.0.0.0/24"));
  assert.equal(validateInNetwork("200.1.2.3", "0.0.0.0/0"), undefined);
  assert.equal(validateInNetwork("2001:db8::ffff", "2001:db8::/64"), undefined);
  assert.ok(validateInNetwork("2001:db8:0:1::", "2001:db8::/64"));
});
