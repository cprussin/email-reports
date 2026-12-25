//! Finds the documents inside the archives reporters send.
//!
//! Formats are told apart by content, because reporters name files loosely. A
//! member that cannot be read is a problem, and the rest are still read.

use std::io::{Cursor, Read};

use flate2::read::MultiGzDecoder;

use crate::Problem;
use crate::text::one_line;

/// Most bytes decompressed for one message. A Worker has 128 MB in all.
const MAX_DECOMPRESSED: u64 = 32 * 1024 * 1024;

/// Most archives nested in one another.
const MAX_NESTING: usize = 4;

const TAR_MAGIC_OFFSET: usize = 257;

/// One file, out of whatever held it.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Document {
    pub(crate) label: String,
    pub(crate) data: Vec<u8>,
}

/// Collects documents and problems, within one size budget.
#[derive(Debug)]
pub(crate) struct Unpacker {
    pub(crate) documents: Vec<Document>,
    pub(crate) problems: Vec<Problem>,
    remaining: u64,
}

impl Unpacker {
    pub(crate) const fn new() -> Self {
        Self {
            documents: Vec::new(),
            problems: Vec::new(),
            remaining: MAX_DECOMPRESSED,
        }
    }

    /// Reads every document in `data`, which `label` names.
    pub(crate) fn add(&mut self, label: String, data: Vec<u8>) {
        self.unpack(label, data, 0);
    }

    fn unpack(&mut self, label: String, data: Vec<u8>, depth: usize) {
        let data = if data.starts_with(b"\x1f\x8b") {
            match self.read(MultiGzDecoder::new(data.as_slice())) {
                Ok(data) => data,
                Err(reason) => return self.problem(label, reason),
            }
        } else {
            data
        };

        let is_zip = data.starts_with(b"PK");
        let is_tar = data
            .get(TAR_MAGIC_OFFSET..)
            .is_some_and(|rest| rest.starts_with(b"ustar"));
        if data.iter().all(|byte| *byte == 0) {
            self.problem(label, "file is empty");
        } else if !is_zip && !is_tar {
            self.documents.push(Document { label, data });
        } else if depth >= MAX_NESTING {
            self.problem(label, "archives are nested too deeply");
        } else if is_zip {
            self.unzip(&label, &data, depth);
        } else {
            self.untar(&label, &data, depth);
        }
    }

    fn unzip(&mut self, label: &str, data: &[u8], depth: usize) {
        let mut archive = match zip::ZipArchive::new(Cursor::new(data)) {
            Ok(archive) => archive,
            Err(error) => return self.problem(label, format!("could not unzip: {error}")),
        };
        if archive.is_empty() {
            return self.problem(label, "zip archive is empty");
        }
        for index in 0..archive.len() {
            let file = match archive.by_index(index) {
                Ok(file) => file,
                Err(error) => {
                    self.problem(
                        format!("{label}:{index}"),
                        format!("could not unzip: {error}"),
                    );
                    continue;
                }
            };
            if file.is_dir() && file.size() == 0 {
                continue;
            }
            let name = format!(
                "{label}:{}",
                one_line(&String::from_utf8_lossy(file.name_raw()))
            );
            match self.read(file) {
                Ok(body) => self.unpack(name, body, depth.saturating_add(1)),
                Err(reason) => self.problem(name, reason),
            }
        }
    }

    fn untar(&mut self, label: &str, data: &[u8], depth: usize) {
        let mut cursor = Cursor::new(data);
        if let Err(error) = self.untar_entries(label, &mut cursor, depth) {
            return self.problem(label, format!("could not untar: {error}"));
        }
        // A tar ends in zeros. Anything else is a member that was not read.
        let end = usize::try_from(cursor.position()).unwrap_or(usize::MAX);
        if data.iter().skip(end).any(|byte| *byte != 0) {
            self.problem(label, "tar archive is damaged");
        }
    }

    fn untar_entries(
        &mut self,
        label: &str,
        cursor: &mut Cursor<&[u8]>,
        depth: usize,
    ) -> std::io::Result<()> {
        let mut archive = tar::Archive::new(cursor);
        for entry in archive.entries()? {
            let entry = entry?;
            if !entry.header().entry_type().is_file() {
                continue;
            }
            let path = String::from_utf8_lossy(&entry.path_bytes()).into_owned();
            let name = format!("{label}:{}", one_line(&path));
            match self.read(entry) {
                Ok(body) => self.unpack(name, body, depth.saturating_add(1)),
                Err(reason) => self.problem(name, reason),
            }
        }
        Ok(())
    }

    /// Reads to the end, unless that passes what is left of the budget.
    fn read(&mut self, reader: impl Read) -> Result<Vec<u8>, String> {
        let mut data = Vec::new();
        let read = reader
            .take(self.remaining.saturating_add(1))
            .read_to_end(&mut data)
            .map_err(|error| format!("could not decompress: {error}"))?;
        let read = u64::try_from(read).unwrap_or(u64::MAX);
        self.remaining = self
            .remaining
            .checked_sub(read)
            .ok_or_else(|| format!("holds more than {MAX_DECOMPRESSED} bytes"))?;
        Ok(data)
    }

    fn problem(&mut self, label: impl Into<String>, reason: impl Into<String>) {
        self.problems.push(Problem {
            label: label.into(),
            reason: reason.into(),
        });
    }
}

#[cfg(test)]
mod tests {
    use std::io::{Cursor, Write};

    use flate2::Compression;
    use flate2::write::GzEncoder;
    use zip::write::SimpleFileOptions;

    use super::{MAX_DECOMPRESSED, Unpacker};

    fn gzip(data: &[u8]) -> Vec<u8> {
        let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
        encoder.write_all(data).unwrap();
        encoder.finish().unwrap()
    }

    fn zip(files: &[(&str, &[u8])]) -> Vec<u8> {
        let mut writer = zip::ZipWriter::new(Cursor::new(Vec::new()));
        for (name, data) in files {
            writer
                .start_file(*name, SimpleFileOptions::default())
                .unwrap();
            writer.write_all(data).unwrap();
        }
        writer.finish().unwrap().into_inner()
    }

    fn tar(files: &[(&str, &[u8])]) -> Vec<u8> {
        let mut builder = tar::Builder::new(Vec::new());
        for (name, data) in files {
            let mut header = tar::Header::new_ustar();
            header.set_size(data.len().try_into().unwrap());
            header.set_mode(0o644);
            builder.append_data(&mut header, name, *data).unwrap();
        }
        builder.into_inner().unwrap()
    }

    /// The labels read, then the labels and reasons that were not.
    fn unpack(data: Vec<u8>) -> (Vec<String>, Vec<String>) {
        let mut unpacker = Unpacker::new();
        unpacker.add("in".to_owned(), data);
        (
            unpacker
                .documents
                .into_iter()
                .map(|d| format!("{}={}", d.label, String::from_utf8(d.data).unwrap()))
                .collect(),
            unpacker
                .problems
                .into_iter()
                .map(|p| format!("{}: {}", p.label, p.reason))
                .collect(),
        )
    }

    #[test]
    fn reads_every_envelope() {
        let none: Vec<String> = Vec::new();
        assert_eq!(
            unpack(b"a".to_vec()),
            (vec!["in=a".to_owned()], none.clone())
        );
        assert_eq!(unpack(gzip(b"a")), (vec!["in=a".to_owned()], none.clone()));
        assert_eq!(
            unpack(zip(&[("x", b"a"), ("y", &gzip(b"b"))])),
            (vec!["in:x=a".to_owned(), "in:y=b".to_owned()], none.clone())
        );
        assert_eq!(
            unpack(gzip(&tar(&[("x", b"a"), ("y", b"b")]))),
            (vec!["in:x=a".to_owned(), "in:y=b".to_owned()], none)
        );
    }

    #[test]
    fn a_damaged_member_does_not_hide_the_others() {
        let mut damaged = gzip(b"b");
        damaged.truncate(12);
        let (read, problems) = unpack(zip(&[("x", &damaged), ("y", b"a")]));
        assert_eq!(read, ["in:y=a"]);
        assert_eq!(problems.len(), 1);
        assert!(problems[0].starts_with("in:x: could not decompress"));
    }

    #[test]
    fn a_damaged_tar_keeps_what_came_first() {
        let mut data = tar(&[("x", b"a"), ("y", b"b")]);
        data[1024] = 0xff;
        let (read, problems) = unpack(data);
        assert_eq!(read, ["in:x=a"]);
        assert_eq!(problems.len(), 1);
    }

    #[test]
    fn a_member_past_the_end_marker_is_a_problem() {
        let mut data = tar(&[("x", b"a")]);
        data.extend(tar(&[("y", b"b")]));
        let (read, problems) = unpack(data);
        assert_eq!(read, ["in:x=a"]);
        assert_eq!(problems, ["in: tar archive is damaged"]);
    }

    #[test]
    fn refuses_a_decompression_bomb() {
        let size = usize::try_from(MAX_DECOMPRESSED).unwrap() + 1;
        let (read, problems) = unpack(gzip(&vec![b'a'; size]));
        assert_eq!(read, Vec::<String>::new());
        assert_eq!(problems, ["in: holds more than 33554432 bytes"]);
    }

    #[test]
    fn refuses_deep_nesting() {
        let nested = (0..5).fold(b"a".to_vec(), |data, _| zip(&[("x", &data)]));
        let (read, problems) = unpack(nested);
        assert_eq!(read, Vec::<String>::new());
        assert_eq!(problems, ["in:x:x:x:x: archives are nested too deeply"]);
    }

    #[test]
    fn empty_input_is_a_problem() {
        assert_eq!(unpack(Vec::new()).1, ["in: file is empty"]);
        assert_eq!(unpack(gzip(b"")).1, ["in: file is empty"]);
        assert_eq!(unpack(zip(&[])).1, ["in: zip archive is empty"]);
    }
}
