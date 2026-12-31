// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 Itay Glick

//! OPC UA server identification over the binary transport (opc.tcp). A read-only GetEndpoints:
//! the server returns its own ApplicationDescription (name, product/application URI), from which
//! the maker and model are derived. No session is opened and the address space is not read.

use std::io::{Read, Write};
use std::net::{Ipv4Addr, TcpStream};

use super::{tcp, Found};

/// GetEndpoints over opc.tcp: Hello, OpenSecureChannel (SecurityPolicy None), then one MSG.
pub fn opcua(ip: Ipv4Addr, port: u16, f: &mut Found) {
    let url = format!("opc.tcp://{ip}:{port}");
    let Some(mut s) = tcp(ip, port) else { return };

    // Hello / Acknowledge: agree on buffer sizes.
    if s.write_all(&hello(&url)).is_err() {
        return;
    }
    if read_message(&mut s).is_none_or(|m| !m.starts_with(b"ACK")) {
        return;
    }

    // OpenSecureChannel with no security, then take the channel and token it grants.
    if s.write_all(&open_secure_channel()).is_err() {
        return;
    }
    let Some(opn) = read_message(&mut s).filter(|m| m.starts_with(b"OPN")) else { return };
    let Some((channel, token)) = open_result(&opn) else { return };

    // GetEndpoints on that channel.
    if s.write_all(&get_endpoints(channel, token, &url)).is_err() {
        return;
    }
    let Some(body) = read_msg_body(&mut s) else { return };
    let apps = endpoints(&body);
    let Some(app) = apps.iter().find(|a| !a.name.is_empty()).or_else(|| apps.first()) else { return };
    let (maker, model) = (vendor_of(app), product_of(app));
    if !maker.is_empty() || !model.is_empty() {
        // GetEndpoints carries no software version, so firmware is left empty.
        f.add("opc-ua", &maker, &model, "");
    }
}

// ───────────────────────── messages ─────────────────────────

/// MessageType (3) + ChunkType (1) + MessageSize (4, the whole message), then the body.
fn frame(kind: &[u8; 4], body: &[u8]) -> Vec<u8> {
    let mut m = kind.to_vec();
    put_u32(&mut m, (body.len() + 8) as u32);
    m.extend(body);
    m
}

fn hello(url: &str) -> Vec<u8> {
    let mut b = vec![];
    put_u32(&mut b, 0); // ProtocolVersion
    put_u32(&mut b, 65535); // ReceiveBufferSize (>= 8192)
    put_u32(&mut b, 65535); // SendBufferSize
    put_u32(&mut b, 0); // MaxMessageSize (0 = no limit)
    put_u32(&mut b, 0); // MaxChunkCount (0 = no limit)
    put_string(&mut b, url); // EndpointUrl
    frame(b"HELF", &b)
}

fn open_secure_channel() -> Vec<u8> {
    let mut b = vec![];
    put_u32(&mut b, 0); // SecureChannelId 0: asking for a new one
    // Asymmetric security header: no policy, no certificates.
    put_string(&mut b, "http://opcfoundation.org/UA/SecurityPolicy#None");
    put_null_bytes(&mut b); // SenderCertificate
    put_null_bytes(&mut b); // ReceiverCertificateThumbprint
    // Sequence header.
    put_u32(&mut b, 1); // SequenceNumber
    put_u32(&mut b, 1); // RequestId
    // Body: OpenSecureChannelRequest (TypeId i=446).
    put_node(&mut b, 446);
    put_request_header(&mut b, 1);
    put_u32(&mut b, 0); // ClientProtocolVersion
    put_u32(&mut b, 0); // RequestType = Issue
    put_u32(&mut b, 1); // SecurityMode = None
    put_null_bytes(&mut b); // ClientNonce (none for an unsecured channel)
    put_u32(&mut b, 3_600_000); // RequestedLifetime (ms)
    frame(b"OPNF", &b)
}

fn get_endpoints(channel: u32, token: u32, url: &str) -> Vec<u8> {
    let mut b = vec![];
    put_u32(&mut b, channel); // SecureChannelId
    put_u32(&mut b, token); // Symmetric security header: TokenId
    put_u32(&mut b, 2); // SequenceNumber
    put_u32(&mut b, 2); // RequestId
    // Body: GetEndpointsRequest (TypeId i=428).
    put_node(&mut b, 428);
    put_request_header(&mut b, 2);
    put_string(&mut b, url); // EndpointUrl
    put_i32(&mut b, -1); // LocaleIds: null array
    put_i32(&mut b, -1); // ProfileUris: null array
    frame(b"MSGF", &b)
}

/// AuthenticationToken (null), Timestamp, RequestHandle, and the fixed-shape remainder.
fn put_request_header(b: &mut Vec<u8>, handle: u32) {
    b.extend([0x00, 0x00]); // AuthenticationToken: NodeId null (two-byte, id 0)
    put_i64(b, filetime()); // Timestamp (Windows FILETIME)
    put_u32(b, handle); // RequestHandle
    put_u32(b, 0); // ReturnDiagnostics
    put_null_string(b); // AuditEntryId
    put_u32(b, 0); // TimeoutHint
    b.extend([0x00, 0x00]); // AdditionalHeader: ExtensionObject TypeId null
    b.push(0x00); // AdditionalHeader: encoding = no body
}

fn filetime() -> i64 {
    let secs = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs());
    // 100-ns ticks since 1601-01-01; 11_644_473_600 s between 1601 and 1970.
    ((secs + 11_644_473_600) * 10_000_000) as i64
}

fn put_u32(b: &mut Vec<u8>, v: u32) {
    b.extend(v.to_le_bytes());
}
fn put_i32(b: &mut Vec<u8>, v: i32) {
    b.extend(v.to_le_bytes());
}
fn put_i64(b: &mut Vec<u8>, v: i64) {
    b.extend(v.to_le_bytes());
}
/// Int32 length then UTF-8 bytes.
fn put_string(b: &mut Vec<u8>, s: &str) {
    put_i32(b, s.len() as i32);
    b.extend(s.as_bytes());
}
fn put_null_string(b: &mut Vec<u8>) {
    put_i32(b, -1);
}
fn put_null_bytes(b: &mut Vec<u8>) {
    put_i32(b, -1);
}
/// A numeric NodeId in namespace 0: two-byte form up to 255, else four-byte.
fn put_node(b: &mut Vec<u8>, id: u16) {
    if id <= 0xff {
        b.extend([0x00, id as u8]);
    } else {
        b.push(0x01);
        b.push(0x00);
        b.extend(id.to_le_bytes());
    }
}

// ───────────────────────── reading the wire ─────────────────────────

/// One whole message, by the size in its header. At most 1 MiB, so a bad length cannot hang us.
fn read_message(s: &mut TcpStream) -> Option<Vec<u8>> {
    let mut head = [0u8; 8];
    s.read_exact(&mut head).ok()?;
    let size = u32::from_le_bytes([head[4], head[5], head[6], head[7]]) as usize;
    if size < 8 || size > 1 << 20 {
        return None;
    }
    let mut rest = vec![0u8; size - 8];
    s.read_exact(&mut rest).ok()?;
    let mut msg = head.to_vec();
    msg.extend(rest);
    Some(msg)
}

/// The service body of a MSG answer, chunks (ChunkType 'C') joined, stripping each chunk's
/// header (8), SecureChannelId (4), TokenId (4) and sequence header (8).
fn read_msg_body(s: &mut TcpStream) -> Option<Vec<u8>> {
    let mut body = vec![];
    for _ in 0..16 {
        let msg = read_message(s)?;
        if !msg.starts_with(b"MSG") {
            return None;
        }
        body.extend(msg.get(24..)?);
        match msg.get(3) {
            Some(b'F') => return Some(body),
            Some(b'C') => continue,
            _ => return None,
        }
    }
    None
}

/// The channel id and token id an OpenSecureChannel answer grants.
fn open_result(msg: &[u8]) -> Option<(u32, u32)> {
    let mut r = R::new(msg);
    r.skip(8)?; // message header
    r.skip(4)?; // SecureChannelId
    r.string()?; // SecurityPolicyUri
    r.bytes()?; // SenderCertificate
    r.bytes()?; // ReceiverCertificateThumbprint
    r.skip(8)?; // sequence header
    r.node_id()?; // TypeId
    r.response_header()?;
    r.skip(4)?; // ServerProtocolVersion
    let channel = r.u32()?; // ChannelSecurityToken.ChannelId
    let token = r.u32()?; // ChannelSecurityToken.TokenId
    Some((channel, token))
}

/// A server's self-description, carried on each endpoint.
struct App {
    app_uri: String,
    product_uri: String,
    name: String,
}

/// Parse a GetEndpoints response body (TypeId, ResponseHeader, then the EndpointDescription array).
fn endpoints(body: &[u8]) -> Vec<App> {
    let mut out = vec![];
    let mut r = R::new(body);
    if r.node_id().is_none() || r.response_header().is_none() {
        return out;
    }
    let Some(count) = r.i32() else { return out };
    for _ in 0..count.max(0) {
        match read_endpoint(&mut r) {
            Some(a) => out.push(a),
            None => break,
        }
    }
    out
}

/// One EndpointDescription: every field is read so the cursor reaches the next endpoint.
fn read_endpoint(r: &mut R) -> Option<App> {
    r.string()?; // EndpointUrl
    // ApplicationDescription:
    let app_uri = r.string()?; // ApplicationUri
    let product_uri = r.string()?; // ProductUri
    let (_, name) = r.localized_text()?; // ApplicationName
    r.u32()?; // ApplicationType
    r.string()?; // GatewayServerUri
    r.string()?; // DiscoveryProfileUri
    r.string_array()?; // DiscoveryUrls
    // rest of the EndpointDescription:
    r.bytes()?; // ServerCertificate
    r.u32()?; // MessageSecurityMode
    r.string()?; // SecurityPolicyUri
    for _ in 0..r.i32()?.max(0) {
        // UserTokenPolicy
        r.string()?; // PolicyId
        r.u32()?; // TokenType
        r.string()?; // IssuedTokenType
        r.string()?; // IssuerEndpointUrl
        r.string()?; // SecurityPolicyUri
    }
    r.string()?; // TransportProfileUri
    r.u8()?; // SecurityLevel
    Some(App { app_uri, product_uri, name })
}

/// Maker from the product URI's organization, else the application URI's, else the name's first word.
/// The product URI is preferred: the application URI usually embeds the host name, not the vendor.
fn vendor_of(a: &App) -> String {
    for uri in [a.product_uri.as_str(), a.app_uri.as_str()] {
        let v = org(uri);
        if !v.is_empty() {
            return v;
        }
    }
    a.name.split_whitespace().next().unwrap_or("").to_string()
}

/// Model from the application name, else the last segment of the product URI.
fn product_of(a: &App) -> String {
    if !a.name.is_empty() {
        return a.name.clone();
    }
    a.product_uri.rsplit(['/', ':']).find(|s| !s.is_empty()).unwrap_or("").to_string()
}

/// "urn:Siemens:S7-1500" -> "Siemens"; "http://www.company.com/x" -> "company".
fn org(uri: &str) -> String {
    let u = uri.trim();
    if let Some(rest) = u.strip_prefix("urn:") {
        return rest.split(':').find(|s| !s.is_empty()).map(domain_label).unwrap_or_default();
    }
    if let Some((_, rest)) = u.split_once("://") {
        return domain_label(rest.split('/').next().unwrap_or(""));
    }
    String::new()
}

/// A plain word stays; a dotted host gives the second-level label ("www.company.com" -> "company").
fn domain_label(s: &str) -> String {
    let labels: Vec<&str> = s.split('.').filter(|x| !x.is_empty()).collect();
    match labels.len() {
        0 => String::new(),
        1 => labels[0].to_string(),
        n => labels[n - 2].to_string(),
    }
}

// ───────────────────────── a cursor over a response ─────────────────────────

struct R<'a> {
    b: &'a [u8],
    at: usize,
}

impl<'a> R<'a> {
    fn new(b: &'a [u8]) -> Self {
        R { b, at: 0 }
    }
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let s = self.b.get(self.at..self.at.checked_add(n)?)?;
        self.at += n;
        Some(s)
    }
    fn skip(&mut self, n: usize) -> Option<()> {
        self.take(n).map(|_| ())
    }
    fn u8(&mut self) -> Option<u8> {
        self.take(1).map(|s| s[0])
    }
    fn u32(&mut self) -> Option<u32> {
        Some(u32::from_le_bytes(self.take(4)?.try_into().ok()?))
    }
    fn i32(&mut self) -> Option<i32> {
        Some(i32::from_le_bytes(self.take(4)?.try_into().ok()?))
    }
    /// Int32 length then UTF-8; a negative length is a null string.
    fn string(&mut self) -> Option<String> {
        let n = self.i32()?;
        if n < 0 {
            return Some(String::new());
        }
        Some(String::from_utf8_lossy(self.take(n as usize)?).into_owned())
    }
    /// A ByteString, skipped; a negative length is null.
    fn bytes(&mut self) -> Option<()> {
        let n = self.i32()?;
        if n < 0 {
            return Some(());
        }
        self.skip(n as usize)
    }
    /// An array of strings, skipped.
    fn string_array(&mut self) -> Option<()> {
        for _ in 0..self.i32()?.max(0) {
            self.string()?;
        }
        Some(())
    }
    /// A NodeId, skipped, by the identifier kind in the low nibble of the encoding byte.
    fn node_id(&mut self) -> Option<()> {
        match self.u8()? & 0x0f {
            0x00 => self.skip(1), // two-byte: id u8
            0x01 => self.skip(3), // four-byte: ns u8, id u16
            0x02 => self.skip(6), // numeric: ns u16, id u32
            0x03 => {
                // string: ns u16, String
                self.skip(2)?;
                self.string()?;
                Some(())
            }
            0x04 => self.skip(18), // guid: ns u16, 16 bytes
            0x05 => {
                // bytestring: ns u16, ByteString
                self.skip(2)?;
                self.bytes()?;
                Some(())
            }
            _ => None,
        }
    }
    /// LocalizedText: an encoding-mask byte, then the present fields.
    fn localized_text(&mut self) -> Option<(String, String)> {
        let mask = self.u8()?;
        let locale = if mask & 0x01 != 0 { self.string()? } else { String::new() };
        let text = if mask & 0x02 != 0 { self.string()? } else { String::new() };
        Some((locale, text))
    }
    /// DiagnosticInfo: a mask, then the present fields, inner info being recursive.
    fn diagnostic(&mut self) -> Option<()> {
        let mask = self.u8()?;
        if mask & 0x01 != 0 {
            self.skip(4)?; // SymbolicId
        }
        if mask & 0x02 != 0 {
            self.skip(4)?; // NamespaceUri
        }
        if mask & 0x04 != 0 {
            self.skip(4)?; // LocalizedText
        }
        if mask & 0x08 != 0 {
            self.skip(4)?; // Locale
        }
        if mask & 0x10 != 0 {
            self.string()?; // AdditionalInfo
        }
        if mask & 0x20 != 0 {
            self.skip(4)?; // InnerStatusCode
        }
        if mask & 0x40 != 0 {
            self.diagnostic()?; // InnerDiagnosticInfo
        }
        Some(())
    }
    /// An ExtensionObject, skipped: a TypeId NodeId, an encoding byte, and a body when present.
    fn ext_object(&mut self) -> Option<()> {
        self.node_id()?;
        match self.u8()? {
            0x00 => Some(()),               // no body
            0x01 | 0x02 => self.bytes(),    // ByteString or XmlElement, both length-prefixed
            _ => None,
        }
    }
    /// The ResponseHeader common to every service answer.
    fn response_header(&mut self) -> Option<()> {
        self.skip(8)?; // Timestamp
        self.skip(4)?; // RequestHandle
        self.skip(4)?; // ServiceResult
        self.diagnostic()?; // ServiceDiagnostics
        self.string_array()?; // StringTable
        self.ext_object() // AdditionalHeader
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A GetEndpoints answer body with two endpoints: a Siemens server and a URL-named one.
    fn endpoints_answer() -> Vec<u8> {
        let mut b = vec![];
        put_node(&mut b, 431); // GetEndpointsResponse TypeId
        // ResponseHeader:
        put_i64(&mut b, 0); // Timestamp
        put_u32(&mut b, 2); // RequestHandle
        put_u32(&mut b, 0); // ServiceResult
        b.push(0x00); // ServiceDiagnostics (empty)
        put_null_string(&mut b); // StringTable (null array)
        b.extend([0x00, 0x00, 0x00]); // AdditionalHeader (null ExtensionObject)
        // Endpoints:
        put_i32(&mut b, 2);
        push_endpoint(&mut b, "urn:HOST:Siemens:S7", "urn:Siemens:S7-1500/OpcUaServer", "SIMATIC S7-1500 OPC UA Server");
        push_endpoint(&mut b, "urn:HOST:UA", "http://www.unifiedautomation.com/products", "");
        b
    }

    fn push_endpoint(b: &mut Vec<u8>, app_uri: &str, product_uri: &str, name: &str) {
        put_string(b, "opc.tcp://host:4840"); // EndpointUrl
        // ApplicationDescription:
        put_string(b, app_uri);
        put_string(b, product_uri);
        b.push(0x02); // ApplicationName: text only
        put_string(b, name);
        put_u32(b, 0); // ApplicationType = Server
        put_null_string(b); // GatewayServerUri
        put_null_string(b); // DiscoveryProfileUri
        put_i32(b, -1); // DiscoveryUrls
        // rest:
        put_null_bytes(b); // ServerCertificate
        put_u32(b, 1); // MessageSecurityMode = None
        put_string(b, "http://opcfoundation.org/UA/SecurityPolicy#None");
        put_i32(b, 1); // one UserTokenPolicy
        put_string(b, "anon"); // PolicyId
        put_u32(b, 0); // TokenType = Anonymous
        put_null_string(b); // IssuedTokenType
        put_null_string(b); // IssuerEndpointUrl
        put_null_string(b); // SecurityPolicyUri
        put_string(b, "http://opcfoundation.org/UA-Profile/Transport/uatcp-uasc-uabinary");
        b.push(0); // SecurityLevel
    }

    #[test]
    fn reads_endpoints() {
        let apps = endpoints(&endpoints_answer());
        assert_eq!(apps.len(), 2);
        assert_eq!(apps[0].name, "SIMATIC S7-1500 OPC UA Server");
        assert_eq!(apps[0].product_uri, "urn:Siemens:S7-1500/OpcUaServer");
        assert_eq!(vendor_of(&apps[0]), "Siemens");
        assert_eq!(product_of(&apps[0]), "SIMATIC S7-1500 OPC UA Server");
        // Second endpoint: vendor from a URL product URI, model from the product URI's tail.
        assert_eq!(vendor_of(&apps[1]), "unifiedautomation");
        assert_eq!(product_of(&apps[1]), "products");
    }

    #[test]
    fn cut_answers_do_not_panic() {
        let full = endpoints_answer();
        for n in 0..full.len() {
            let _ = endpoints(&full[..n]);
            let _ = open_result(&full[..n]);
        }
    }
}
