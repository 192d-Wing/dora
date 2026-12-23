import { useCallback, useEffect, useState } from "react";
import Box from "@cloudscape-design/components/box";
import Button from "@cloudscape-design/components/button";
import Header from "@cloudscape-design/components/header";
import Pagination from "@cloudscape-design/components/pagination";
import Select from "@cloudscape-design/components/select";
import SpaceBetween from "@cloudscape-design/components/space-between";
import Table from "@cloudscape-design/components/table";
import Tabs from "@cloudscape-design/components/tabs";
import ContentLayout from "@cloudscape-design/components/content-layout";
import Alert from "@cloudscape-design/components/alert";
import CollectionPreferences from "@cloudscape-design/components/collection-preferences";
import { api, listAll, Family, V4Lease, V6Lease } from "../api";
import ClientFilters, { filterParams, NO_FILTER } from "../components/ClientFilters";
import ConfirmModal from "../components/ConfirmModal";
import { formatClientId } from "../utils/clientId";
import { useNotifications } from "../components/Notifications";
import RefreshControl, { useAutoRefresh } from "../components/RefreshControl";
import { toCsv, downloadCsv } from "../utils/csv";
import { useTablePreferences } from "../hooks/useTablePreferences";

/** A lease of either family. */
type Lease = Omit<V4Lease, "family" | "ip"> & Partial<Omit<V6Lease, "family">>;

const DEFAULT_PAGE_SIZE = 50;

const V4_COLUMNS = [
  { id: "ip", label: "IP Address" },
  { id: "state", label: "State" },
  { id: "network", label: "Network" },
  { id: "client_id", label: "Client ID" },
  { id: "expires_at", label: "Expires" },
  { id: "source", label: "Source" },
  { id: "actions", label: "Actions" },
];

const V6_COLUMNS = [
  { id: "ip", label: "IP / Prefix" },
  { id: "state", label: "State" },
  { id: "lease_type", label: "Type" },
  { id: "network", label: "Network" },
  { id: "client_id", label: "Client ID" },
  { id: "expires_at", label: "Expires" },
  { id: "source", label: "Source" },
  { id: "actions", label: "Actions" },
];

const PAGE_SIZE_OPTIONS = [
  { value: 25, label: "25" },
  { value: 50, label: "50" },
  { value: 100, label: "100" },
];

const STATE_OPTIONS = [
  { label: "All states", value: "" },
  { label: "Leased", value: "leased" },
  { label: "Reserved", value: "reserved" },
  { label: "Probated", value: "probated" },
  { label: "Released", value: "released" },
  { label: "Expired", value: "expired" },
];

/** A lease that was released has the start of 1970 as its expiry. */
function formatExpiry(time?: string): string {
  const date = new Date(time ?? 0);
  return date.getTime() > 0 ? date.toLocaleString() : "-";
}

/** What the UI needs to know about each family. */
const FAMILIES = {
  v4: { name: "DHCPv4", columns: V4_COLUMNS, list: api.leasesV4 },
  v6: { name: "DHCPv6", columns: V6_COLUMNS, list: api.leasesV6 },
};

const CSV_COLUMNS: Record<Family, [string, (lease: Lease) => unknown][]> = {
  v4: [
    ["IP", (l) => l.ip],
    ["State", (l) => l.state],
    ["Network", (l) => l.network],
    ["Client ID", (l) => l.client_id],
    ["Expires", (l) => l.expires_at],
    ["Source", (l) => l.source],
  ],
  v6: [
    ["IP", (l) => l.ip],
    ["Prefix", (l) => l.prefix],
    ["State", (l) => l.state],
    ["Type", (l) => l.lease_type],
    ["Network", (l) => l.network],
    ["Client ID", (l) => l.client_id],
    ["IAID", (l) => l.iaid],
    ["Expires", (l) => l.expires_at],
    ["Source", (l) => l.source],
  ],
};

/** Only a lease in the database that has a client can be released. */
function canRelease(lease: Lease): boolean {
  return (
    !!lease.ip &&
    !!lease.client_id &&
    lease.source === "database" &&
    ["leased", "reserved"].includes(lease.state)
  );
}

function LeaseTable({ family }: Readonly<{ family: Family }>) {
  const { name, columns, list } = FAMILIES[family];
  const { notify } = useNotifications();
  const [prefs, setPrefs] = useTablePreferences(`${family}-leases`, {
    pageSize: DEFAULT_PAGE_SIZE,
    wrapLines: false,
    visibleColumns: columns.map((c) => c.id),
  });
  const [items, setItems] = useState<Lease[]>([]);
  const [total, setTotal] = useState(0);
  const [page, setPage] = useState(1);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [stateFilter, setStateFilter] = useState(STATE_OPTIONS[0]);
  const [filter, setFilter] = useState(NO_FILTER);
  const [releaseTarget, setReleaseTarget] = useState<Lease | null>(null);
  const [releasing, setReleasing] = useState(false);

  const confirmRelease = async () => {
    if (!releaseTarget?.ip) return;
    setReleasing(true);
    setError(null);
    try {
      await api.releaseLease(family, releaseTarget.ip);
      notify("success", `Lease ${releaseTarget.ip} released.`);
      setReleaseTarget(null);
      load();
    } catch (err) {
      setError(String(err));
    } finally {
      setReleasing(false);
    }
  };

  const load = useCallback(() => {
    setLoading(true);
    setError(null);
    const params = {
      ...filterParams({ ...filter, state: stateFilter.value }),
      limit: String(prefs.pageSize),
      offset: String((page - 1) * prefs.pageSize),
    };

    list(params)
      .then((res) => {
        setItems(res.items);
        setTotal(res.meta.total);
      })
      .catch((err) => setError(String(err)))
      .finally(() => setLoading(false));
  }, [list, page, prefs.pageSize, stateFilter.value, filter]);

  const refresh = useAutoRefresh(load, 0);

  useEffect(() => {
    load();
  }, [load]);

  const search = () => {
    // another page is loaded by itself
    if (page === 1) load();
    else setPage(1);
  };

  const exportCsv = async () => {
    const params = filterParams({ ...filter, state: stateFilter.value });
    const leases = await listAll<Lease>(list, params).catch((err) => setError(String(err)));
    if (!leases) return;
    const csv = CSV_COLUMNS[family];
    const rows = leases.map((lease) => csv.map(([, value]) => String(value(lease) ?? "")));
    downloadCsv(`dhcp${family}-leases.csv`, toCsv(csv.map(([header]) => header), rows));
  };

  return (
    <SpaceBetween size="m">
      {error && <Alert type="error" dismissible onDismiss={() => setError(null)}>{error}</Alert>}
      <Table
        loading={loading}
        loadingText="Loading leases..."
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
                <RefreshControl
                  onRefresh={load}
                  intervalSeconds={refresh.intervalSeconds}
                  onIntervalChange={refresh.setIntervalSeconds}
                  paused={refresh.paused}
                  onPausedChange={refresh.setPaused}
                />
              </SpaceBetween>
            }
          >
            {name} Leases
          </Header>
        }
        filter={
          <ClientFilters family={family} filter={filter} onChange={setFilter} onSearch={search}>
            <Select
              selectedOption={stateFilter}
              onChange={({ detail }) => {
                setStateFilter(detail.selectedOption as typeof stateFilter);
                setPage(1);
              }}
              options={STATE_OPTIONS}
            />
          </ClientFilters>
        }
        pagination={
          <Pagination
            currentPageIndex={page}
            pagesCount={Math.max(1, Math.ceil(total / prefs.pageSize))}
            onChange={({ detail }) => setPage(detail.currentPageIndex)}
          />
        }
        columnDisplay={columns.map((c) => ({ id: c.id, visible: prefs.visibleColumns.includes(c.id) }))}
        wrapLines={prefs.wrapLines}
        preferences={
          <CollectionPreferences
            title="Table preferences"
            confirmLabel="Confirm"
            cancelLabel="Cancel"
            preferences={{
              pageSize: prefs.pageSize,
              wrapLines: prefs.wrapLines,
              visibleContent: prefs.visibleColumns,
            }}
            onConfirm={({ detail }) =>
              setPrefs({
                pageSize: detail.pageSize ?? DEFAULT_PAGE_SIZE,
                wrapLines: detail.wrapLines ?? false,
                visibleColumns: (detail.visibleContent as string[]) ?? columns.map((c) => c.id),
              })
            }
            pageSizePreference={{ title: "Page size", options: PAGE_SIZE_OPTIONS }}
            wrapLinesPreference={{ label: "Wrap lines", description: "Wrap long cell content" }}
            visibleContentPreference={{
              title: "Visible columns",
              options: [{ label: "Columns", options: columns.map((c) => ({ id: c.id, label: c.label })) }],
            }}
          />
        }
        columnDefinitions={[
          {
            id: "ip",
            header: family === "v4" ? "IP Address" : "IP / Prefix",
            cell: (item) => item.ip ?? item.prefix ?? "-",
            sortingField: "ip",
            width: family === "v4" ? 180 : 280,
          },
          {
            id: "state",
            header: "State",
            cell: (item) => <LeaseStateBadge state={item.state} />,
            sortingField: "state",
            width: 120,
          },
          {
            id: "lease_type",
            header: "Type",
            cell: (item) => item.lease_type?.toUpperCase() ?? "-",
            width: 100,
          },
          {
            id: "network",
            header: "Network",
            cell: (item) => item.network,
            width: family === "v4" ? 180 : 250,
          },
          {
            id: "client_id",
            header: "Client ID",
            cell: (item) => formatClientId(item.client_id),
            width: 220,
          },
          {
            id: "expires_at",
            header: "Expires",
            cell: (item) => formatExpiry(item.expires_at),
            sortingField: "expires_at",
          },
          {
            id: "source",
            header: "Source",
            cell: (item) => item.source ?? "-",
            width: 100,
          },
          {
            id: "actions",
            header: "Actions",
            cell: (item) =>
              canRelease(item) ? (
                <Button variant="inline-link" onClick={() => setReleaseTarget(item)}>
                  Release
                </Button>
              ) : (
                "-"
              ),
            width: 100,
          },
        ]}
        empty={
          <Box textAlign="center" color="inherit">
            <b>No leases</b>
            <Box variant="p" color="inherit">No {name} leases found.</Box>
          </Box>
        }
      />
      <ConfirmModal
        visible={releaseTarget !== null}
        header="Release Lease"
        confirmLabel="Release"
        busy={releasing}
        error={error}
        onConfirm={confirmRelease}
        onDismiss={() => setReleaseTarget(null)}
      >
        Release lease for <strong>{releaseTarget?.ip}</strong> in network{" "}
        <strong>{releaseTarget?.network}</strong>? The address will be returned to the pool.
      </ConfirmModal>
    </SpaceBetween>
  );
}

function LeaseStateBadge({ state }: Readonly<{ state: string }>) {
  const colors: Record<string, string> = {
    leased: "#037f0c",
    reserved: "#0972d3",
    probated: "#8D6B09",
    released: "#656871",
    expired: "#d91515",
  };
  return (
    <Box
      display="inline-block"
      fontSize="body-s"
      fontWeight="bold"
      color="inherit"
    >
      <span style={{ color: colors[state] ?? "#656871" }}>{state}</span>
    </Box>
  );
}

export default function Leases() {
  return (
    <ContentLayout header={<Header variant="h1">Leases</Header>}>
      <Tabs
        tabs={[
          { id: "v4", label: "DHCPv4", content: <LeaseTable family="v4" /> },
          { id: "v6", label: "DHCPv6", content: <LeaseTable family="v6" /> },
        ]}
      />
    </ContentLayout>
  );
}
