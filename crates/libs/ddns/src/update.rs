use std::{
    net::{IpAddr, Ipv4Addr, SocketAddr},
    str::FromStr,
    time::Duration,
};

use dora_core::{
    dhcproto::{Name, NameError},
    hickory_proto::{
        self,
        op::{DnsRequest, DnsRequestOptions, ResponseCode},
        rr::{
            DNSClass, RecordData,
            RecordType::{self, Unknown},
            TSigner,
            rdata::{A, PTR},
        },
    },
    tracing::{debug, error, trace},
};
// hickory-proto 0.26 moved the DNS client transport into hickory-net.
use hickory_net::{
    NetError,
    runtime::TokioRuntimeProvider,
    udp::UdpClientStream,
    xfer::{DnsRequestSender, FirstAnswer},
};

use crate::dhcid::DhcId;

pub struct Updater {
    client: UdpClientStream<TokioRuntimeProvider>,
}

impl Updater {
    pub async fn new(dst: SocketAddr, tsig: Option<TSigner>) -> Result<Self, UpdateError> {
        // todo: create stream per forward/reverse server
        let mut stream_builder = UdpClientStream::builder(dst, TokioRuntimeProvider::default())
            .with_timeout(Some(Duration::from_secs(5)));
        if let Some(tsig) = tsig {
            trace!(signer_name = ?tsig.signer_name(), "added signer to ddns update");
            stream_builder = stream_builder.with_signer(Some(tsig));
        }

        // In hickory-net 0.26 `build()` is synchronous; the socket is bound
        // lazily on first send.
        let client = stream_builder.build();

        Ok(Self { client })
    }
    pub async fn forward(
        &mut self,
        zone: Name,
        domain: Name,
        duid: DhcId,
        leased: Ipv4Addr,
        lease_length: u32,
    ) -> Result<(), UpdateError> {
        let ttl = calculate_ttl(lease_length);
        let (duid, legacy) = duid.current();
        let message = update(
            // todo: get zone origin
            zone.clone(),
            domain.clone(),
            duid.clone(),
            leased,
            ttl,
            false,
        )?;
        let request = DnsRequest::new(message, DnsRequestOptions::default());
        let resp = self.client.send_message(request).first_answer().await?;
        if resp.response_code == ResponseCode::NoError {
            Ok(())
        } else if resp.response_code == ResponseCode::YXDomain {
            debug!(?resp, "got back YXDOMAIN, sending update with dhcid prereq");
            let present = |replaces: Option<DhcId>| {
                let (zone, domain) = (zone.clone(), domain.clone());
                update_present(zone, domain, duid.clone(), replaces, leased, ttl, false)
            };
            let mut code = self.send(present(None)?).await?;
            // the DHCID is not this one, but it may be ours from an earlier version
            if code == ResponseCode::NXRRSet && legacy.is_some() {
                debug!("got back NXRRSET, replacing the DHCID if it is the client's older one");
                code = self.send(present(legacy)?).await?;
            }
            if code == ResponseCode::NoError {
                debug!("got NOERROR, updated DNS");
                Ok(())
            } else {
                error!("failed to update dns");
                Err(UpdateError::ResponseCode(code))
            }
        } else {
            Err(UpdateError::ResponseCode(resp.response_code))
        }
    }
    pub async fn reverse(
        &mut self,
        zone: Name,
        domain: Name,
        duid: DhcId,
        leased: Ipv4Addr,
        lease_length: u32,
    ) -> Result<(), UpdateError> {
        let ttl = calculate_ttl(lease_length);

        let (duid, _) = duid.current();
        let message = delete(zone, domain.clone(), duid, leased, ttl, false)?;
        let request = DnsRequest::new(message, DnsRequestOptions::default());
        let resp = self.client.send_message(request).first_answer().await?;
        if resp.response_code == ResponseCode::NoError {
            Ok(())
        } else {
            Err(UpdateError::ResponseCode(resp.response_code))
        }
    }

    /// Remove the forward records of a lease that ended (RFC 4703 §5.5), but
    /// only if the DHCID matches this client's, so we never delete another
    /// client's records. Records that are already gone count as removed.
    ///
    /// Two updates: the A record of `leased` goes first, and the DHCID only when
    /// no address is left at the name, since the client may meanwhile have
    /// registered it for another address. If the DHCID is the client's older one
    /// ([`DhcId::current`]), it is that one that counts.
    pub async fn forward_cleanup(
        &mut self,
        zone: Name,
        domain: Name,
        duid: DhcId,
        leased: Ipv4Addr,
    ) -> Result<(), UpdateError> {
        let address = |duid| cleanup_forward(zone.clone(), domain.clone(), duid, leased, false);
        let (mut duid, legacy) = duid.current();
        let mut removed = self.send(address(duid.clone())?).await;
        if let (Ok(ResponseCode::NXRRSet), Some(legacy)) = (&removed, legacy) {
            duid = legacy;
            removed = self.send(address(duid.clone())?).await;
        }
        // does nothing if the address is still there
        let dhcid = self
            .send_delete(cleanup_dhcid(zone, domain, duid, false)?)
            .await;
        removed.and_then(deleted).and(dhcid)
    }

    /// Remove the reverse PTR + DHCID records for `leased`'s in-addr.arpa name.
    ///
    /// With `domain`, only while the PTR still names it. Without, whatever is
    /// there is removed, so if the address has been leased again this would
    /// remove the new client's PTR: only do that for an address just released.
    pub async fn reverse_cleanup(
        &mut self,
        zone: Name,
        leased: Ipv4Addr,
        domain: Option<Name>,
    ) -> Result<(), UpdateError> {
        let message = cleanup_reverse(zone, leased, domain, false)?;
        self.send_delete(message).await
    }

    async fn send_delete(
        &mut self,
        message: hickory_proto::op::Message,
    ) -> Result<(), UpdateError> {
        deleted(self.send(message).await?)
    }

    async fn send(
        &mut self,
        message: hickory_proto::op::Message,
    ) -> Result<ResponseCode, UpdateError> {
        let request = DnsRequest::new(message, DnsRequestOptions::default());
        let resp = self.client.send_message(request).first_answer().await?;
        Ok(resp.response_code)
    }
}

/// Whether the answer to a cleanup means that nothing of ours is left.
fn deleted(code: ResponseCode) -> Result<(), UpdateError> {
    match code {
        // NoError = deleted. NXDomain (name absent) and NXRRSet (the DHCID
        // or PTR prerequisite didn't match, or the RRset was already gone)
        // both mean there is nothing of ours left to remove, and YXRRSet that
        // the name still has an address and keeps its DHCID: the desired end
        // states of an idempotent, gated cleanup.
        ResponseCode::NoError
        | ResponseCode::NXDomain
        | ResponseCode::NXRRSet
        | ResponseCode::YXRRSet => Ok(()),
        rc => Err(UpdateError::ResponseCode(rc)),
    }
}

impl Drop for Updater {
    fn drop(&mut self) {
        self.client.shutdown();
    }
}

pub fn update(
    zone_origin: Name,
    name: Name,
    duid: DhcId,
    leased: Ipv4Addr,
    ttl: u32,
    use_edns: bool,
) -> Result<hickory_proto::op::Message, NameError> {
    use hickory_proto::{
        op::UpdateMessage,
        rr::{DNSClass, RData, Record, rdata::NULL},
    };

    let mut message = update_msg(zone_origin, use_edns);

    let mut prerequisite = Record::update0(name.clone(), 0, RecordType::ANY);
    prerequisite.dns_class = DNSClass::NONE;
    message.add_pre_requisite(prerequisite);

    let a_record = Record::from_rdata(name.clone(), ttl, A(leased).into_rdata());
    let dhcid_record = Record::from_rdata(
        name.clone(),
        ttl,
        RData::Unknown {
            code: Unknown(49),
            rdata: NULL::with(duid.rdata(&name)?),
        },
    );
    message.add_update(a_record);
    message.add_update(dhcid_record);

    trace!(update = ?message, "created ddns update message");

    Ok(message)
}

/// Build the update of a name that exists: replace its address if the DHCID there
/// is `duid`'s (RFC 4703 §5.3.2). With `replaces`, the DHCID must be that one, and
/// `duid`'s takes its place in the same update.
pub fn update_present(
    zone_origin: Name,
    name: Name,
    duid: DhcId,
    replaces: Option<DhcId>,
    leased: Ipv4Addr,
    ttl: u32,
    use_edns: bool,
) -> Result<hickory_proto::op::Message, NameError> {
    use hickory_proto::{op::UpdateMessage, rr::Record};
    let mut message = update_msg(zone_origin, use_edns);

    let mut prerequisite = Record::update0(name.clone(), 0, RecordType::ANY);
    // use ANY to check only update if this name is present
    prerequisite.dns_class = DNSClass::ANY;
    message.add_pre_requisite(prerequisite);

    // add dhcid to prereqs, will only update if dhcid is present
    let present = dhcid_is(&name, replaces.as_ref().unwrap_or(&duid))?;
    message.add_pre_requisite(present.clone());
    if replaces.is_some() {
        // this specific RR (class NONE)
        let mut old = present;
        old.dns_class = DNSClass::NONE;
        message.add_update(old);
        let mut new = dhcid_is(&name, &duid)?;
        new.ttl = ttl;
        message.add_update(new);
    }

    // replace the address: the client has moved here from its previous one
    let mut previous = Record::update0(name.clone(), 0, RecordType::A);
    previous.dns_class = DNSClass::ANY;
    message.add_update(previous);
    let a_record: Record = Record::from_rdata(name, ttl, A(leased).into_rdata());
    message.add_update(a_record);

    trace!(update = ?message, "created update message with dhcid");
    Ok(message)
}

pub fn delete(
    zone_origin: Name,
    name: Name,
    duid: DhcId,
    leased: Ipv4Addr,
    ttl: u32,
    use_edns: bool,
) -> Result<hickory_proto::op::Message, NameError> {
    use hickory_proto::{
        op::UpdateMessage,
        rr::{RData, Record, RecordType, rdata::NULL},
    };

    let rev_ip = Name::from_str(&reverse_ip(leased)).unwrap();
    let mut message = update_msg(zone_origin, use_edns);

    // delete all RRsets of the name (class ANY, RFC 2136 §2.5.3)
    let mut previous = Record::update0(rev_ip.clone(), 0, RecordType::ANY);
    previous.dns_class = DNSClass::ANY;
    message.add_update(previous);
    // add
    let ptr_record = Record::from_rdata(rev_ip.clone(), ttl, PTR(name.clone()).into_rdata());
    let dhcid_record = Record::from_rdata(
        rev_ip,
        ttl,
        RData::Unknown {
            code: Unknown(49),
            rdata: NULL::with(duid.rdata(&name)?),
        },
    );
    message.add_update(ptr_record);
    message.add_update(dhcid_record);

    trace!(update = ?message, "created delete message");
    Ok(message)
}

/// The prerequisite that the DHCID at `name` is `duid`'s (value-dependent, RFC
/// 2136 §2.4.2), so another client's records are never touched.
fn dhcid_is(name: &Name, duid: &DhcId) -> Result<hickory_proto::rr::Record, NameError> {
    use hickory_proto::rr::{RData, Record, rdata::NULL};
    Ok(Record::from_rdata(
        name.clone(),
        0,
        RData::Unknown {
            code: Unknown(49),
            rdata: NULL::with(duid.rdata(name)?),
        },
    ))
}

/// Build the first half of a forward-zone cleanup: delete the A RR of `leased`
/// at `name` if our DHCID is there. RFC 4703 §5.5 / RFC 2136 §2.5.4.
pub fn cleanup_forward(
    zone_origin: Name,
    name: Name,
    duid: DhcId,
    leased: Ipv4Addr,
    use_edns: bool,
) -> Result<hickory_proto::op::Message, NameError> {
    use hickory_proto::{op::UpdateMessage, rr::Record};

    let mut message = update_msg(zone_origin, use_edns);
    message.add_pre_requisite(dhcid_is(&name, &duid)?);

    // this specific RR (class NONE)
    let mut a_del = Record::from_rdata(name, 0, A(leased).into_rdata());
    a_del.dns_class = DNSClass::NONE;
    message.add_update(a_del);

    trace!(update = ?message, "created forward cleanup message");
    Ok(message)
}

/// Build the second half: delete the DHCID at `name` if it is ours and no
/// address is left there.
pub fn cleanup_dhcid(
    zone_origin: Name,
    name: Name,
    duid: DhcId,
    use_edns: bool,
) -> Result<hickory_proto::op::Message, NameError> {
    use hickory_proto::{op::UpdateMessage, rr::Record};

    let mut message = update_msg(zone_origin, use_edns);
    message.add_pre_requisite(dhcid_is(&name, &duid)?);
    for address in [RecordType::A, RecordType::AAAA] {
        // "RRset does not exist" (RFC 2136 §2.4.3)
        let mut absent = Record::update0(name.clone(), 0, address);
        absent.dns_class = DNSClass::NONE;
        message.add_pre_requisite(absent);
    }
    let mut dhcid_del = Record::update0(name, 0, Unknown(49));
    dhcid_del.dns_class = DNSClass::ANY;
    message.add_update(dhcid_del);

    trace!(update = ?message, "created forward dhcid cleanup message");
    Ok(message)
}

/// Build a reverse-zone cleanup: delete the PTR + DHCID RRsets at the leased
/// address's in-addr.arpa name, if `domain` is given only while the PTR names it.
pub fn cleanup_reverse(
    zone_origin: Name,
    leased: Ipv4Addr,
    domain: Option<Name>,
    use_edns: bool,
) -> Result<hickory_proto::op::Message, NameError> {
    use hickory_proto::{op::UpdateMessage, rr::Record};

    let rev_ip = Name::from_str(&reverse_ip(leased))?;
    let mut message = update_msg(zone_origin, use_edns);

    if let Some(domain) = domain {
        message.add_pre_requisite(Record::from_rdata(
            rev_ip.clone(),
            0,
            PTR(domain).into_rdata(),
        ));
    }

    // delete the PTR and DHCID RRsets at the reverse name (class ANY, ttl 0)
    let mut ptr_del = Record::update0(rev_ip.clone(), 0, RecordType::PTR);
    ptr_del.dns_class = DNSClass::ANY;
    let mut dhcid_del = Record::update0(rev_ip, 0, RecordType::Unknown(49));
    dhcid_del.dns_class = DNSClass::ANY;
    message.add_update(ptr_del);
    message.add_update(dhcid_del);

    trace!(update = ?message, "created reverse cleanup message");
    Ok(message)
}

fn update_msg(zone_origin: Name, use_edns: bool) -> hickory_proto::op::Message {
    use hickory_proto::{
        op::{Edns, Message, MessageType, OpCode, Query, UpdateMessage},
        rr::{DNSClass, RecordType},
    };
    const MAX_PAYLOAD_LEN: u16 = 1232;

    let mut zone = Query::new();
    zone.set_name(zone_origin)
        .set_query_class(DNSClass::IN)
        .set_query_type(RecordType::SOA);

    // Message::new sets id/type/op_code up front; recursion-desired defaults to
    // false, which is what an UPDATE requires.
    let mut message = Message::new(rand::random(), MessageType::Query, OpCode::Update);

    message.add_zone(zone);

    if use_edns {
        let mut edns = Edns::new();
        edns.set_max_payload(MAX_PAYLOAD_LEN);
        edns.set_version(0);
        message.set_edns(edns);
    }

    message
}

pub fn reverse_ip<I: Into<IpAddr>>(ip: I) -> String {
    let ip = ip.into();
    match ip {
        IpAddr::V4(ip) => {
            let [a, b, c, d] = ip.octets();
            format!("{}.{}.{}.{}.in-addr.arpa.", d, c, b, a)
        }
        IpAddr::V6(ip) => {
            let mut s = ip
                .octets()
                .iter()
                .rev()
                .map(|o| {
                    // convert u8 into reverse nibbles
                    // 1 byte fa -> "a.f"
                    let a = char::from_digit(((*o >> 4) & 0xF) as u32, 16).unwrap();
                    let b = char::from_digit((*o & 0xF) as u32, 16).unwrap();
                    format!("{b}.{a}")
                })
                .collect::<Vec<String>>()
                .join(".");
            s.push_str(".ip6.arpa.");
            s
        }
    }
}

fn calculate_ttl(lease_length: u32) -> u32 {
    // Per RFC 4702 DDNS RR TTL should be given by:
    // ((lease life time / 3) < 10 minutes) ? 10 minutes : (lease life time / 3)
    if lease_length < 1800 {
        600
    } else {
        lease_length / 3
    }
}

#[derive(thiserror::Error, Debug)]
pub enum UpdateError {
    #[error("got {0:?} instead of NoError")]
    ResponseCode(ResponseCode),
    #[error("got {0:?} instead of NoError")]
    ClientError(#[from] NameError),
    #[error("dns transport error: {0}")]
    Net(#[from] NetError),
}

#[cfg(test)]
mod test {
    use super::*;
    use crate::dhcid::IdType;
    use dora_core::hickory_proto::op::MessageType::Query;
    use dora_core::hickory_proto::op::{OpCode, UpdateMessage};
    use dora_core::hickory_proto::rr::DNSClass::IN;
    use dora_core::hickory_proto::rr::rdata::NULL;
    use dora_core::hickory_proto::rr::{RData, Record};
    use std::net::Ipv6Addr;

    #[test]
    fn test_rev_ip() {
        assert_eq!(
            &reverse_ip(Ipv4Addr::from([192, 168, 0, 1])),
            "1.0.168.192.in-addr.arpa."
        )
    }
    #[test]
    fn test_rev_ip6() {
        assert_eq!(
            &reverse_ip(
                "2001:0db8:0a0b:12f0:0000:0000:0000:0001"
                    .parse::<Ipv6Addr>()
                    .unwrap()
            ),
            "1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.f.2.1.b.0.a.0.8.b.d.0.1.0.0.2.ip6.arpa."
        )
    }

    #[test]
    fn test_update_message() {
        // Message captured from a running Kea/Bind9 DDNS update (for reference).
        //let from_kea = BASE64_STANDARD.decode("wbYoAAABAAEAAgABA2xhYgAABgABCG91dHJpZGVywAwA/wD+AAAAAAAAwBUAAQABAAAEsAAECkVFNMAVADEAAQAABLAAIwABAasTowCr6hY874Nyfq0krHOxnvk5GwMgYIi6N1UY6lTRCGtlYS1iaW5kAAD6AP8AAAAAAD0LaG1hYy1zaGEyNTYAAABpbnyOASwAIB0XNv7B7IFpFMfsWXNH4jrSjqApS61geEUuVlin/bPBMsUAAAAA").unwrap();
        //let message = Message::from_vec(from_kea.as_slice());
        //println!("{:#?}", message);
        let zone_origin = Name::from_ascii("lab.").unwrap();
        let name = Name::from_ascii("outrider").unwrap();

        let dhcid = DhcId::new(IdType::ClientId, hex::decode("010708090a0b0c").unwrap());
        let address = Ipv4Addr::new(10, 10, 10, 10);

        // Assert the shape and values of most of the request packet.
        // TSIG is applied by Hickory if needed right before the packet is sent.
        let update = update(
            zone_origin.clone(),
            name.clone(),
            dhcid.clone(),
            address,
            1800,
            false,
        )
        .unwrap();
        // hickory-proto 0.26 exposes Message/Record sections as public fields
        // and the UpdateMessage trait accessors (zones/prerequisites/updates)
        // rather than the old message_type()/queries()/name_servers() methods.
        assert_eq!(update.metadata.message_type, Query);
        assert_eq!(update.metadata.op_code, OpCode::Update);
        let queries = update.zones();
        assert_eq!(queries.len(), 1);
        assert_eq!(queries[0].name(), &zone_origin);
        let prerequisites = update.prerequisites();
        assert_eq!(prerequisites.len(), 1);
        let answer_record = prerequisites[0].clone();
        assert_eq!(&answer_record.name, &name);
        let name_servers = update.updates();
        assert_eq!(name_servers.len(), 2);
        let name_server_1 = name_servers[0].clone();
        assert_eq!(&name_server_1.name, &name);
        assert_eq!(name_server_1.dns_class, IN);
        assert_eq!(name_server_1.ttl, 1800);
        let name_server_1_rdata: Record = name_server_1.into_record_of_rdata();
        let should_be: Record =
            Record::from_rdata(name.clone(), 1800, A::new(10, 10, 10, 10).into_rdata());
        assert_eq!(name_server_1_rdata, should_be);
        let name_server_2 = name_servers[1].clone();
        assert_eq!(&name_server_2.name, &name);
        assert_eq!(name_server_2.dns_class, IN);
        assert_eq!(name_server_2.ttl, 1800);
        let name_server_2_rdata: Record = name_server_2.into_record_of_rdata();
        let should_be_2 = Record::from_rdata(
            name.clone(),
            1800,
            RData::Unknown {
                code: Unknown(49),
                rdata: NULL::with(dhcid.rdata(&name).unwrap()),
            },
        );
        assert_eq!(name_server_2_rdata, should_be_2);
    }
}
