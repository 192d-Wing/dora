import { useEffect, useState } from "react";
import Box from "@cloudscape-design/components/box";
import Button from "@cloudscape-design/components/button";
import FormField from "@cloudscape-design/components/form-field";
import Header from "@cloudscape-design/components/header";
import Input from "@cloudscape-design/components/input";
import Pagination from "@cloudscape-design/components/pagination";
import SpaceBetween from "@cloudscape-design/components/space-between";
import Table from "@cloudscape-design/components/table";
import Tabs from "@cloudscape-design/components/tabs";
import ContentLayout from "@cloudscape-design/components/content-layout";
import Alert from "@cloudscape-design/components/alert";
import { api, listAll, Family, V6Reservation } from "../api";
import ClientFilters, { filterParams, NO_FILTER } from "../components/ClientFilters";
import ConfirmModal from "../components/ConfirmModal";
import { useNotifications } from "../components/Notifications";
import { toCsv, downloadCsv } from "../utils/csv";

/** A reservation of either family. Only v6 has prefixes. */
type Reservation = Omit<V6Reservation, "family">;

const PAGE_SIZE = 50;

const IPV4_RE = /^(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d\d?)$/;
const IPV6_RE = /^([0-9a-fA-F]{0,4}:){2,7}[0-9a-fA-F]{0,4}$/;

const MAC_RE = /^[0-9a-f]{2}(?:[:-]?[0-9a-f]{2}){5}$/i;
const DUID_RE = /^(?:[0-9a-f]{2}[:-]?)+$/i;

/** What the UI needs to know about each family. */
const FAMILIES = {
  v4: {
    name: "DHCPv4",
    list: api.reservationsV4,
    ip: { label: "IP Address", example: "192.168.1.100", pattern: IPV4_RE, error: "Enter a valid IPv4 address" },
    client: {
      label: "MAC Address",
      description: "Reservations by DHCP option need the API or the config file.",
      example: "aa:bb:cc:dd:ee:ff",
      pattern: MAC_RE,
      error: "Enter a MAC address (e.g. aa:bb:cc:dd:ee:ff)",
      match: (value: string): Record<string, string> => ({ chaddr: value }),
    },
  },
  v6: {
    name: "DHCPv6",
    list: api.reservationsV6,
    ip: { label: "IPv6 Address", example: "2001:db8:1::100", pattern: IPV6_RE, error: "Enter a valid IPv6 address" },
    client: {
      label: "Client DUID",
      description: "In hexadecimal, as in the Client ID column of the leases.",
      example: "00030001aabbccddeeff",
      pattern: DUID_RE,
      error: "Enter a DUID in hexadecimal",
      match: (value: string): Record<string, string> => ({ duid: value.replace(/[^0-9a-f]/gi, "") }),
    },
  },
};

function ReservationTable({ family }: Readonly<{ family: Family }>) {
  const { name, list, ip, client } = FAMILIES[family];
  const { notify } = useNotifications();
  const [items, setItems] = useState<Reservation[]>([]);
  const [total, setTotal] = useState(0);
  const [page, setPage] = useState(1);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [filter, setFilter] = useState(NO_FILTER);

  const [createVisible, setCreateVisible] = useState(false);
  const [createIp, setCreateIp] = useState("");
  const [createMatch, setCreateMatch] = useState("");
  const [creating, setCreating] = useState(false);
  const [showErrors, setShowErrors] = useState(false);

  const [deleteTarget, setDeleteTarget] = useState<Reservation | null>(null);
  const [deleting, setDeleting] = useState(false);

  const load = () => {
    setLoading(true);
    setError(null);
    const params = {
      ...filterParams(filter),
      limit: String(PAGE_SIZE),
      offset: String((page - 1) * PAGE_SIZE),
    };

    list(params)
      .then((res) => {
        setItems(res.items);
        setTotal(res.meta.total);
      })
      .catch((err) => setError(String(err)))
      .finally(() => setLoading(false));
  };

  useEffect(() => {
    load();
  }, [page]);

  const search = () => {
    // another page is loaded by itself
    if (page === 1) load();
    else setPage(1);
  };

  const openCreate = () => {
    setError(null);
    setCreateIp("");
    setCreateMatch("");
    setShowErrors(false);
    setCreateVisible(true);
  };

  const ipValid = ip.pattern.test(createIp);
  const clientValid = client.pattern.test(createMatch.trim());
  const ipErr = showErrors && !ipValid ? ip.error : undefined;
  const matchErr = showErrors && !clientValid ? client.error : undefined;

  const submitCreate = async () => {
    setShowErrors(true);
    if (!ipValid || !clientValid) return;
    const match = client.match(createMatch.trim());

    setCreating(true);
    setError(null);
    try {
      await api.createReservation(family, { family, ip: createIp, match });
      notify("success", `Reservation ${createIp} created.`);
      setCreateVisible(false);
      load();
    } catch (err) {
      setError(String(err));
    } finally {
      setCreating(false);
    }
  };

  const confirmDelete = async () => {
    if (!deleteTarget?.ip) return;
    setDeleting(true);
    setError(null);
    try {
      await api.deleteReservation(family, deleteTarget.ip);
      notify("success", `Reservation ${deleteTarget.ip} deleted.`);
      setDeleteTarget(null);
      load();
    } catch (err) {
      setError(String(err));
    } finally {
      setDeleting(false);
    }
  };

  const exportCsv = async () => {
    const reservations = await listAll<Reservation>(list, filterParams(filter)).catch((err) =>
      setError(String(err))
    );
    if (!reservations) return;
    const address = family === "v4" ? ["IP"] : ["IP", "Prefix"];
    const rows = reservations.map((r) => [
      ...[r.ip ?? "", r.prefix ?? ""].slice(0, address.length),
      r.network ?? "",
      r.source,
      formatMatch(r.match),
    ]);
    downloadCsv(`dhcp${family}-reservations.csv`, toCsv([...address, "Network", "Source", "Match"], rows));
  };

  return (
    <SpaceBetween size="m">
      {error && <Alert type="error" dismissible onDismiss={() => setError(null)}>{error}</Alert>}
      <Table
        loading={loading}
        loadingText="Loading reservations..."
        items={items}
        trackBy={(item) => `${item.ip ?? item.prefix}-${item.source}`}
        variant="full-page"
        stickyHeader
        header={
          <Header
            counter={`(${total})`}
            actions={
              <SpaceBetween direction="horizontal" size="xs">
                <Button iconName="download" onClick={exportCsv}>Export CSV</Button>
                <Button iconName="refresh" onClick={load} />
                <Button variant="primary" onClick={openCreate}>
                  Add reservation
                </Button>
              </SpaceBetween>
            }
          >
            {name} Reservations
          </Header>
        }
        filter={<ClientFilters family={family} filter={filter} onChange={setFilter} onSearch={search} />}
        pagination={
          <Pagination
            currentPageIndex={page}
            pagesCount={Math.max(1, Math.ceil(total / PAGE_SIZE))}
            onChange={({ detail }) => setPage(detail.currentPageIndex)}
          />
        }
        columnDefinitions={[
          {
            id: "ip",
            header: family === "v4" ? "IP Address" : "IP / Prefix",
            cell: (item) => item.ip ?? item.prefix ?? "-",
            width: family === "v4" ? 180 : 280,
          },
          {
            id: "network",
            header: "Network",
            cell: (item) => item.network ?? "-",
            width: family === "v4" ? 180 : 250,
          },
          {
            id: "source",
            header: "Source",
            cell: (item) => <SourceBadge source={item.source} />,
            width: 120,
          },
          {
            id: "match",
            header: "Match",
            cell: (item) => formatMatch(item.match),
          },
          {
            id: "actions",
            header: "Actions",
            cell: (item) =>
              item.source === "runtime" && item.ip ? (
                <Button variant="inline-link" onClick={() => setDeleteTarget(item)}>
                  Delete
                </Button>
              ) : (
                <Box color="text-status-inactive" fontSize="body-s">
                  {item.source === "config" ? "config" : "-"}
                </Box>
              ),
            width: 100,
          },
        ]}
        empty={
          <Box textAlign="center" color="inherit">
            <b>No reservations</b>
            <Box variant="p" color="inherit">No {name} reservations found.</Box>
          </Box>
        }
      />

      <ConfirmModal
        visible={createVisible}
        header={`Add ${name} Reservation`}
        confirmLabel="Create reservation"
        busy={creating}
        error={error}
        onConfirm={submitCreate}
        onDismiss={() => setCreateVisible(false)}
      >
        <SpaceBetween size="m">
          <FormField label={ip.label} errorText={ipErr}>
            <Input
              value={createIp}
              onChange={({ detail }) => setCreateIp(detail.value)}
              placeholder={ip.example}
              invalid={!!ipErr}
            />
          </FormField>
          <FormField label={client.label} description={client.description} errorText={matchErr}>
            <Input
              value={createMatch}
              onChange={({ detail }) => setCreateMatch(detail.value)}
              placeholder={client.example}
              invalid={!!matchErr}
            />
          </FormField>
        </SpaceBetween>
      </ConfirmModal>

      <ConfirmModal
        visible={deleteTarget !== null}
        header="Delete Reservation"
        confirmLabel="Delete"
        busy={deleting}
        error={error}
        onConfirm={confirmDelete}
        onDismiss={() => setDeleteTarget(null)}
      >
        Delete reservation for <strong>{deleteTarget?.ip}</strong>?{" "}
        Match: <strong>{deleteTarget ? formatMatch(deleteTarget.match) : ""}</strong>
      </ConfirmModal>
    </SpaceBetween>
  );
}

function SourceBadge({ source }: Readonly<{ source: string }>) {
  const color = source === "runtime" ? "#0972d3" : "#656871";
  return (
    <Box display="inline-block" fontSize="body-s" fontWeight="bold">
      <span style={{ color }}>{source}</span>
    </Box>
  );
}

function formatMatch(match: Record<string, unknown>): string {
  return Object.entries(match)
    .map(([k, v]) => {
      const display = typeof v === "object" && v !== null ? JSON.stringify(v) : String(v);
      return `${k}: ${display}`;
    })
    .join(", ");
}

export default function Reservations() {
  return (
    <ContentLayout header={<Header variant="h1">Reservations</Header>}>
      <Tabs
        tabs={[
          { id: "v4", label: "DHCPv4", content: <ReservationTable family="v4" /> },
          { id: "v6", label: "DHCPv6", content: <ReservationTable family="v6" /> },
        ]}
      />
    </ContentLayout>
  );
}
