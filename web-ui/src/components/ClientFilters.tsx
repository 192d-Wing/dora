import type { ReactNode } from "react";
import Button from "@cloudscape-design/components/button";
import Input from "@cloudscape-design/components/input";
import SpaceBetween from "@cloudscape-design/components/space-between";
import type { Family } from "../api";

export interface ClientFilter {
  ip: string;
  network: string;
  client_id: string;
}

export const NO_FILTER: ClientFilter = { ip: "", network: "", client_id: "" };

/** The filters that are set, as query parameters. */
export function filterParams(filter: object): Record<string, string> {
  return Object.fromEntries(Object.entries(filter).filter(([, value]) => value));
}

/** The search fields that the lease and the reservation lists have in common. */
export default function ClientFilters({
  family,
  filter,
  onChange,
  onSearch,
  children,
}: Readonly<{
  family: Family;
  filter: ClientFilter;
  onChange: (filter: ClientFilter) => void;
  onSearch: () => void;
  children?: ReactNode;
}>) {
  const fields: [keyof ClientFilter, string][] = [
    ["ip", family === "v4" ? "Filter by IP" : "Filter by IP / prefix"],
    ["network", "Filter by network (CIDR)"],
    ["client_id", family === "v4" ? "Filter by client ID" : "Filter by client ID (DUID)"],
  ];
  return (
    <SpaceBetween direction="horizontal" size="s">
      {children}
      {fields.map(([field, placeholder]) => (
        <Input
          key={field}
          placeholder={placeholder}
          value={filter[field]}
          onChange={({ detail }) => onChange({ ...filter, [field]: detail.value })}
          onKeyDown={({ detail }) => {
            if (detail.key === "Enter") onSearch();
          }}
        />
      ))}
      <Button onClick={onSearch}>Search</Button>
    </SpaceBetween>
  );
}
