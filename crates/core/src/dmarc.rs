//! DMARC aggregate reports.

use encoding_rs::{Encoding, UTF_8};
use roxmltree::Node;
use serde::{Deserialize, Serialize};

use crate::text::one_line;

/// What a field says when the report leaves it out.
const UNSTATED: &str = "unknown";

/// Latest timestamp kept: the year 3000. Some reporters send milliseconds.
const MAX_TIMESTAMP: u64 = 32_503_680_000;

/// Why a document is not a DMARC report.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum Error {
    /// The text is not in the encoding it names, or that encoding is unknown.
    #[error("not readable as {0}")]
    Encoding(String),
    /// The document is not well-formed XML.
    #[error("not valid XML: {0}")]
    Xml(String),
    /// The document is XML of another kind.
    #[error("not a DMARC report (root element is <{0}>)")]
    Root(String),
}

/// One reporter's account of one domain's mail.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Report {
    /// Who sent the report.
    pub org: String,
    /// The reporter's own ID for it, unique only to that reporter.
    pub report_id: Option<String>,
    /// The domain the policy was found at.
    pub domain: String,
    /// The first second covered, in Unix time.
    pub begin: Option<u64>,
    /// The last second covered, in Unix time.
    pub end: Option<u64>,
    /// Mail seen, grouped by source.
    pub records: Vec<Record>,
    /// Why each record left out of `records` was unreadable.
    pub skipped: Vec<String>,
}

/// A batch of messages from one source, all with one outcome.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Record {
    /// The header-from domain.
    pub domain: String,
    /// The policy that applied, such as `p=reject` or `sp=none`.
    pub policy: String,
    /// The sending address.
    pub ip: String,
    /// How many messages.
    pub count: u64,
    /// What the receiver did with them.
    pub disposition: String,
    /// The aligned DKIM verdict.
    pub dkim: String,
    /// The aligned SPF verdict.
    pub spf: String,
    /// Each DKIM signature found.
    pub dkim_auth: Vec<DkimAuth>,
    /// Each SPF check made.
    pub spf_auth: Vec<SpfAuth>,
    /// Why the receiver departed from the policy.
    pub overrides: Vec<Override>,
    /// Whether a signature aligned with `domain` verified.
    pub aligned_dkim: bool,
}

/// One DKIM signature and its result.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
pub struct DkimAuth {
    /// The signing domain.
    pub domain: String,
    /// The key it named.
    pub selector: String,
    /// Whether it verified.
    pub result: String,
}

/// One SPF check and its result.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
pub struct SpfAuth {
    /// The domain checked.
    pub domain: String,
    /// Whether it passed.
    pub result: String,
}

/// A reason for not applying the policy.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
pub struct Override {
    /// The kind of reason, such as `forwarded`.
    pub kind: String,
    /// The receiver's note, if any.
    pub comment: String,
}

impl Record {
    /// Whether DMARC passed: either identifier aligned and authenticated.
    #[must_use]
    pub fn passed(&self) -> bool {
        self.dkim == "pass" || self.spf == "pass"
    }
}

/// Reads a report.
///
/// # Errors
///
/// When `data` is not a DMARC report. A single unreadable record is listed in
/// [`Report::skipped`] instead.
pub fn parse(data: &[u8]) -> Result<Report, Error> {
    let xml = decode(data)?;
    let document = roxmltree::Document::parse(&xml)
        .map_err(|error| Error::Xml(one_line(&error.to_string())))?;
    let root = document.root_element();
    if root.tag_name().name() != "feedback" {
        return Err(Error::Root(one_line(root.tag_name().name())));
    }

    let metadata = child(root, "report_metadata");
    let published = child(root, "policy_published");
    let range = metadata.and_then(|node| child(node, "date_range"));
    let policy = Policy {
        domain: domain(published, "domain").unwrap_or_default(),
        own: verdict(published, "p"),
        subdomains: text(published, "sp").map(|value| value.to_lowercase()),
    };

    let mut records = Vec::new();
    let mut skipped = Vec::new();
    for node in children(Some(root), "record") {
        match record(node, &policy) {
            Ok(record) if record.count == 0 => {}
            Ok(record) => records.push(record),
            Err(reason) => skipped.push(reason),
        }
    }

    Ok(Report {
        org: text(metadata, "org_name").unwrap_or_else(|| UNSTATED.to_owned()),
        report_id: text(metadata, "report_id"),
        domain: policy.domain,
        begin: timestamp(range, "begin"),
        end: timestamp(range, "end"),
        records,
        skipped,
    })
}

struct Policy {
    domain: String,
    own: String,
    subdomains: Option<String>,
}

impl Policy {
    /// The policy governing `domain`. `sp`, when published, governs subdomains.
    fn for_domain(&self, domain: &str) -> String {
        match &self.subdomains {
            Some(policy) if domain != self.domain && is_under(domain, &self.domain) => {
                format!("sp={policy}")
            }
            _ => format!("p={}", self.own),
        }
    }
}

fn record(node: Node<'_, '_>, policy: &Policy) -> Result<Record, String> {
    let row = child(node, "row");
    let evaluated = row.and_then(|row| child(row, "policy_evaluated"));
    let auth = child(node, "auth_results");

    let count = text(row, "count").unwrap_or_default();
    let count = count
        .parse()
        .map_err(|_| format!("record with unreadable <count> {count:?}"))?;

    let header_from =
        domain(child(node, "identifiers"), "header_from").unwrap_or_else(|| policy.domain.clone());
    let dkim_auth: Vec<_> = children(auth, "dkim")
        .map(|entry| DkimAuth {
            domain: domain(Some(entry), "domain").unwrap_or_default(),
            selector: text(Some(entry), "selector").unwrap_or_default(),
            result: verdict(Some(entry), "result"),
        })
        .collect();
    let aligned_dkim = dkim_auth.iter().any(|signature| {
        signature.result == "pass" && is_aligned(&signature.domain, &header_from, &policy.domain)
    });

    Ok(Record {
        policy: policy.for_domain(&header_from),
        domain: header_from,
        ip: text(row, "source_ip").unwrap_or_else(|| UNSTATED.to_owned()),
        count,
        disposition: verdict(evaluated, "disposition"),
        dkim: verdict(evaluated, "dkim"),
        spf: verdict(evaluated, "spf"),
        dkim_auth,
        spf_auth: children(auth, "spf")
            .map(|entry| SpfAuth {
                domain: domain(Some(entry), "domain").unwrap_or_default(),
                result: verdict(Some(entry), "result"),
            })
            .collect(),
        overrides: children(evaluated, "reason")
            .map(|entry| Override {
                kind: verdict(Some(entry), "type"),
                comment: text(Some(entry), "comment").unwrap_or_default(),
            })
            .collect(),
        aligned_dkim,
    })
}

/// Decodes XML by its byte order mark, else its declaration, else as UTF-8.
fn decode(data: &[u8]) -> Result<String, Error> {
    let encoding = match (Encoding::for_bom(data), declared_encoding(data)) {
        (Some((encoding, _)), _) => encoding,
        (None, Some(label)) => Encoding::for_label(label.as_bytes())
            .ok_or_else(|| Error::Encoding(one_line(&label)))?,
        (None, None) => UTF_8,
    };
    let (text, _, malformed) = encoding.decode(data);
    if malformed {
        Err(Error::Encoding(encoding.name().to_owned()))
    } else {
        Ok(text.into_owned())
    }
}

fn declared_encoding(data: &[u8]) -> Option<String> {
    let start = String::from_utf8_lossy(data.get(..200).unwrap_or(data)).into_owned();
    let (declaration, _) = start.trim_start().strip_prefix("<?xml")?.split_once("?>")?;
    let (_, value) = declaration.split_once("encoding")?;
    let value = value.trim_start().strip_prefix('=')?.trim_start();
    let quote = value.chars().next().filter(|c| matches!(c, '"' | '\''))?;
    value.split(quote).nth(1).map(str::to_owned)
}

/// Whether two domains align, as relaxed alignment has it.
///
/// This has no public suffix list. Two names align when both are at or under
/// the policy's domain, or when one is at or under the other. Whatever that
/// misses is reported as unknown.
fn is_aligned(domain: &str, header_from: &str, policy_domain: &str) -> bool {
    let share_a_policy = is_under(header_from, policy_domain) && is_under(domain, policy_domain);
    let is_within = |name: &str, parent: &str| parent.contains('.') && is_under(name, parent);
    share_a_policy || is_within(domain, header_from) || is_within(header_from, domain)
}

/// Whether `name` is `parent` or a subdomain of it.
pub(crate) fn is_under(name: &str, parent: &str) -> bool {
    !parent.is_empty()
        && name
            .strip_suffix(parent)
            .is_some_and(|rest| rest.is_empty() || rest.ends_with('.'))
}

/// Child elements by local name. Some reporters add a namespace.
fn children<'a, 'input: 'a>(
    node: Option<Node<'a, 'input>>,
    name: &'static str,
) -> impl Iterator<Item = Node<'a, 'input>> {
    node.into_iter()
        .flat_map(|node| node.children())
        .filter(move |child| child.is_element() && child.tag_name().name() == name)
}

fn child<'a, 'input: 'a>(node: Node<'a, 'input>, name: &'static str) -> Option<Node<'a, 'input>> {
    children(Some(node), name).next()
}

fn text(node: Option<Node<'_, '_>>, name: &'static str) -> Option<String> {
    let value = one_line(child(node?, name)?.text()?);
    (!value.is_empty()).then_some(value)
}

/// A domain name, which is case-insensitive.
fn domain(node: Option<Node<'_, '_>>, name: &'static str) -> Option<String> {
    text(node, name).map(|value| value.trim_end_matches('.').to_lowercase())
}

fn verdict(node: Option<Node<'_, '_>>, name: &'static str) -> String {
    text(node, name).map_or_else(|| UNSTATED.to_owned(), |value| value.to_lowercase())
}

fn timestamp(node: Option<Node<'_, '_>>, name: &'static str) -> Option<u64> {
    text(node, name)?
        .parse()
        .ok()
        .filter(|value| *value <= MAX_TIMESTAMP)
}

#[cfg(test)]
mod tests {
    use super::{Error, Record, is_aligned, parse};

    fn report(records: &str) -> String {
        format!(
            "<feedback>
              <report_metadata>
                <org_name>test</org_name><report_id>r1</report_id>
                <date_range><begin>1756684800</begin><end>1756771199</end></date_range>
              </report_metadata>
              <policy_published>
                <domain>Example.com</domain><p>reject</p><sp>none</sp>
              </policy_published>
              {records}
            </feedback>"
        )
    }

    fn record(header_from: &str, count: &str, auth: &str) -> String {
        format!(
            "<record>
              <row>
                <source_ip>192.0.2.1</source_ip><count>{count}</count>
                <policy_evaluated>
                  <disposition>none</disposition><dkim>fail</dkim><spf>FAIL</spf>
                  <reason><type>local_policy</type><comment>arc=pass</comment></reason>
                </policy_evaluated>
              </row>
              <identifiers><header_from>{header_from}</header_from></identifiers>
              <auth_results>{auth}</auth_results>
            </record>"
        )
    }

    fn signature(domain: &str, result: &str) -> String {
        format!(
            "<dkim><domain>{domain}</domain><selector>s1</selector><result>{result}</result></dkim>"
        )
    }

    fn parse_one(header_from: &str, auth: &str) -> Record {
        let xml = report(&record(header_from, "3", auth));
        parse(xml.as_bytes()).unwrap().records.remove(0)
    }

    #[test]
    fn reads_a_report() {
        let report = parse(report(&record("example.com", "3", "")).as_bytes()).unwrap();
        assert_eq!(report.org, "test");
        assert_eq!(report.report_id.as_deref(), Some("r1"));
        assert_eq!(report.domain, "example.com");
        assert_eq!(
            (report.begin, report.end),
            (Some(1_756_684_800), Some(1_756_771_199))
        );

        let record = &report.records[0];
        assert_eq!((record.ip.as_str(), record.count), ("192.0.2.1", 3));
        assert_eq!(
            (record.dkim.as_str(), record.spf.as_str()),
            ("fail", "fail")
        );
        assert_eq!(record.overrides[0].comment, "arc=pass");
        assert!(!record.passed());
    }

    #[test]
    fn a_subdomain_gets_the_subdomain_policy() {
        assert_eq!(parse_one("example.com", "").policy, "p=reject");
        assert_eq!(parse_one("news.example.com", "").policy, "sp=none");
        assert_eq!(parse_one("notexample.com", "").policy, "p=reject");
    }

    #[test]
    fn finds_an_aligned_signature() {
        assert!(parse_one("news.example.com", &signature("example.com", "pass")).aligned_dkim);
        assert!(!parse_one("example.com", &signature("example.com", "fail")).aligned_dkim);
        assert!(!parse_one("example.com", &signature("attacker.example", "pass")).aligned_dkim);
    }

    #[test]
    fn alignment_is_relaxed() {
        assert!(is_aligned("example.com", "example.com", "example.com"));
        assert!(is_aligned("mail.example.com", "example.com", ""));
        assert!(is_aligned(
            "mail.example.com",
            "news.example.com",
            "example.com"
        ));
        assert!(is_aligned(
            "example.com",
            "news.example.com",
            "news.example.com"
        ));
        assert!(!is_aligned("mail.example.com", "news.example.com", ""));
        assert!(!is_aligned("example.net", "example.com", "example.com"));
        assert!(!is_aligned("com", "example.com", ""));
        assert!(!is_aligned("", "example.com", "example.com"));
    }

    #[test]
    fn skips_only_the_records_it_cannot_count() {
        let xml = report(
            &["5", "-1", "0", "many"]
                .map(|count| record("example.com", count, ""))
                .concat(),
        );
        let report = parse(xml.as_bytes()).unwrap();
        assert_eq!(report.records.len(), 1);
        assert_eq!(
            report.skipped,
            [
                "record with unreadable <count> \"-1\"",
                "record with unreadable <count> \"many\"",
            ]
        );
    }

    #[test]
    fn reads_a_namespaced_report() {
        let xml = report(&record("example.com", "1", "")).replace(
            "<feedback>",
            "<feedback xmlns=\"urn:ietf:params:xml:ns:dmarc-2.0\">",
        );
        assert_eq!(parse(xml.as_bytes()).unwrap().records.len(), 1);
    }

    #[test]
    fn reads_other_encodings() {
        let mut xml = b"<?xml version='1.0' encoding='iso-8859-1'?>".to_vec();
        xml.extend(
            report("")
                .replace("test", "Zo#")
                .bytes()
                .map(|b| if b == b'#' { 0xe9 } else { b }),
        );
        assert_eq!(parse(&xml).unwrap().org, "Zoé");

        let unknown = b"<?xml version=\"1.0\" encoding=\"nope\"?><feedback/>";
        assert_eq!(parse(unknown), Err(Error::Encoding("nope".to_owned())));
    }

    #[test]
    fn a_millisecond_timestamp_is_dropped() {
        let xml = report("").replace("1756684800", "1756684800000");
        assert_eq!(parse(xml.as_bytes()).unwrap().begin, None);
    }

    #[test]
    fn refuses_what_is_not_a_report() {
        assert_eq!(parse(b"<html/>"), Err(Error::Root("html".to_owned())));
        assert!(matches!(parse(b"<feedback>"), Err(Error::Xml(_))));
        let entity = b"<!DOCTYPE f [<!ENTITY a 'b'>]><feedback>&a;</feedback>";
        assert!(matches!(parse(entity), Err(Error::Xml(_))));
    }
}
