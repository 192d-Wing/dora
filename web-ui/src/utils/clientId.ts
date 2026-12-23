// dora stores the lease of a reserved address under a key of its own: a zero
// byte and this text, then the length and the value of what identifies the
// client, then option 82 if the reservation matches on it.
const RESERVED = "0072657365727665642061646472657373";

/** The client of a lease, in a form that a person can read. */
export function formatClientId(id: string | undefined): string {
  if (!id) return "-";
  if (!id.startsWith(RESERVED)) return id;
  const rest = id.slice(RESERVED.length);
  const end = 4 + Number.parseInt(rest.slice(0, 4), 16) * 2;
  const client = rest.slice(4, end);
  if (rest.length > end) return `${client} (reserved, by option 82)`;
  return `${client.match(/../g)?.join(":") ?? client} (reserved)`;
}
