//! Reads the reports out of a mail message.

use mail_parser::{MessageParser, MessagePart, PartKind};

use crate::text::one_line;
use crate::unpack::{Document, Unpacker};
use crate::{Problem, dmarc, tls};

/// Everything one message holds.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Contents {
    /// DMARC aggregate reports.
    pub dmarc: Vec<dmarc::Report>,
    /// SMTP TLS reports.
    pub tls: Vec<tls::Report>,
    /// What could not be read. A message with no report in it has one.
    pub problems: Vec<Problem>,
}

/// Reads every report in a raw message.
#[must_use]
pub fn read(raw: &[u8]) -> Contents {
    let mut unpacker = Unpacker::new();
    if let Some(message) = MessageParser::default().parse(raw) {
        for part in message.parts().filter(may_hold_a_report) {
            unpacker.add(label(&part), part.decoded().into_owned());
        }
    }

    let mut contents = Contents {
        problems: unpacker.problems,
        ..Contents::default()
    };
    for document in unpacker.documents {
        contents.add(document);
    }
    if contents == Contents::default() {
        contents.problems.push(Problem {
            label: "message".to_owned(),
            reason: "no report in it".to_owned(),
        });
    }
    contents
}

impl Contents {
    fn add(&mut self, Document { label, data }: Document) {
        let result = match first_character(&data) {
            Some(b'<') => dmarc::parse(&data)
                .map(|report| {
                    self.problems
                        .extend(report.skipped.iter().map(|reason| Problem {
                            label: label.clone(),
                            reason: reason.clone(),
                        }));
                    self.dmarc.push(report);
                })
                .map_err(|error| error.to_string()),
            Some(b'{') => tls::parse(&data)
                .map(|report| self.tls.push(report))
                .map_err(|error| error.to_string()),
            _ => Err("neither XML nor JSON".to_owned()),
        };
        if let Err(reason) = result {
            self.problems.push(Problem { label, reason });
        }
    }
}

/// The first byte that is not a byte order mark, a space, or the zero half of
/// a UTF-16 character.
fn first_character(data: &[u8]) -> Option<u8> {
    data.iter().copied().find(|byte| {
        !byte.is_ascii_whitespace() && !matches!(byte, 0 | 0xbb | 0xbf | 0xef | 0xfe | 0xff)
    })
}

/// Whether a part is an attachment rather than the message's own words. Some
/// reporters attach XML as text.
fn may_hold_a_report(part: &MessagePart<'_>) -> bool {
    match part.kind() {
        PartKind::Binary | PartKind::InlineBinary => true,
        PartKind::Text => part
            .content_type()
            .and_then(|content_type| content_type.subtype())
            .is_some_and(|subtype| {
                let subtype = subtype.to_ascii_lowercase();
                subtype.ends_with("xml") || subtype.ends_with("json")
            }),
        PartKind::Html | PartKind::Multipart | PartKind::Message(_) => false,
    }
}

fn label(part: &MessagePart<'_>) -> String {
    part.attachment_name()
        .map_or_else(|| "attachment".to_owned(), one_line)
}

#[cfg(test)]
mod tests {
    use std::io::Write as _;

    use flate2::Compression;
    use flate2::write::GzEncoder;

    use super::read;

    const DMARC: &str = "<feedback><report_metadata><org_name>a</org_name></report_metadata>\
        <policy_published><domain>example.com</domain></policy_published></feedback>";
    const TLS: &str = r#"{"organization-name":"b","report-id":"1","policies":[],
        "date-range":{"start-datetime":"x","end-datetime":"y"}}"#;

    fn hex_gzip(text: &str) -> String {
        let mut gzip = GzEncoder::new(Vec::new(), Compression::default());
        gzip.write_all(text.as_bytes()).unwrap();
        // Quoted-printable, to keep a base64 encoder out of the tests.
        let encoded: Vec<_> = gzip
            .finish()
            .unwrap()
            .iter()
            .map(|b| format!("={b:02X}"))
            .collect();
        encoded
            .chunks(20)
            .map(<[String]>::concat)
            .collect::<Vec<_>>()
            .join("=\r\n")
    }

    fn part(content_type: &str, filename: &str, transfer: &str, body: &str) -> String {
        format!(
            "--b\r\nContent-Type: {content_type}\r\nContent-Disposition: attachment; \
             filename=\"{filename}\"\r\nContent-Transfer-Encoding: {transfer}\r\n\r\n{body}\r\n"
        )
    }

    fn message(parts: &[String]) -> String {
        format!(
            "From: a@example.net\r\nTo: dmarc@example.com\r\nMIME-Version: 1.0\r\n\
             Content-Type: multipart/mixed; boundary=b\r\n\r\n\
             --b\r\nContent-Type: text/plain\r\n\r\nA report.\r\n{}--b--\r\n",
            parts.concat()
        )
    }

    #[test]
    fn reads_attached_reports() {
        let contents = read(
            message(&[
                part(
                    "application/gzip",
                    "d.xml.gz",
                    "quoted-printable",
                    &hex_gzip(DMARC),
                ),
                part(
                    "application/tlsrpt+gzip",
                    "t.json.gz",
                    "quoted-printable",
                    &hex_gzip(TLS),
                ),
                part("text/xml", "d.xml", "7bit", DMARC),
            ])
            .as_bytes(),
        );
        assert_eq!(contents.problems, []);
        assert_eq!(contents.dmarc.len(), 2);
        assert_eq!(contents.dmarc[0].domain, "example.com");
        assert_eq!(contents.tls[0].org, "b");
    }

    #[test]
    fn reads_a_message_that_is_only_a_report() {
        let raw = format!(
            "From: a@example.net\r\nContent-Type: application/gzip; name=d.xml.gz\r\n\
             Content-Transfer-Encoding: quoted-printable\r\n\r\n{}=\r\n",
            hex_gzip(DMARC)
        );
        assert_eq!(read(raw.as_bytes()).dmarc.len(), 1);
    }

    #[test]
    fn an_unreadable_attachment_does_not_hide_a_report() {
        let contents = read(
            message(&[
                part("application/xml", "bad.xml", "7bit", "<feedback>"),
                part("application/xml", "good.xml", "7bit", DMARC),
            ])
            .as_bytes(),
        );
        assert_eq!(contents.dmarc.len(), 1);
        assert_eq!(contents.problems.len(), 1);
        assert_eq!(contents.problems[0].label, "bad.xml");
    }

    #[test]
    fn a_message_without_a_report_is_a_problem() {
        for raw in [message(&[]), String::new()] {
            assert_eq!(read(raw.as_bytes()).problems[0].reason, "no report in it");
        }
    }
}
