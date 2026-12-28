use std::{
    fs::{self},
    io::{Cursor, Error, ErrorKind, Read, Result},
    path::Path,
};

#[cfg(windows)]
const BIN_DATA: &[u8] = include_bytes!("../data.bin");
#[cfg(not(windows))]
const BIN_DATA: &[u8] = &[];
// 4bytes
const LENGTH: usize = 4;
const IDENTIFIER_LENGTH: usize = 8;
const MD5_LENGTH: usize = 32;
const BUF_SIZE: usize = 4096;

pub(crate) struct BinaryData {
    pub md5_code: &'static [u8],
    // compressed gzip data
    pub raw: &'static [u8],
    pub path: String,
}

pub(crate) struct BinaryReader {
    pub files: Vec<BinaryData>,
    pub exe: String,
}

impl Default for BinaryReader {
    fn default() -> Self {
        let (files, exe) = BinaryReader::read();
        Self { files, exe }
    }
}

impl BinaryData {
    fn decompress(&self) -> Result<Vec<u8>> {
        let cursor = Cursor::new(self.raw);
        let mut decoder = brotli::Decompressor::new(cursor, BUF_SIZE);
        let mut buf = Vec::new();
        let read = decoder.read_to_end(&mut buf);
        if format!("{:x}", md5::compute(&buf)).as_bytes() != self.md5_code {
            return Err(read
                .err()
                .unwrap_or_else(|| Error::new(ErrorKind::InvalidData, "damaged")));
        }
        Ok(buf)
    }

    /// `Ok` only when the file is there with its whole content: what is started or installed from
    /// `prefix` afterwards must not be a mix of two versions.
    ///
    /// 只有文件内容完整写好才返回 `Ok`：之后要从这里启动或安装，不能是新旧两版混在一起。
    pub fn write_to_file(&self, prefix: &Path) -> Result<()> {
        let p = prefix.join(&self.path);
        if let Some(parent) = p.parent() {
            fs::create_dir_all(parent)?;
        }
        if p.exists() {
            // check md5
            let f = fs::read(p.clone()).unwrap_or_default();
            let digest = format!("{:x}", md5::compute(&f));
            let md5_record = String::from_utf8_lossy(self.md5_code);
            if digest == md5_record {
                // same, skip this file
                println!("skip {}", &self.path);
                return Ok(());
            } else {
                println!("writing {}", p.display());
                println!("{} -> {}", md5_record, digest)
            }
        }
        fs::write(p, self.decompress()?)
    }
}

impl BinaryReader {
    fn read() -> (Vec<BinaryData>, String) {
        let mut base: usize = 0;
        let mut parsed = vec![];
        assert!(BIN_DATA.len() > IDENTIFIER_LENGTH, "bin data invalid!");
        let mut iden = String::from_utf8_lossy(&BIN_DATA[base..base + IDENTIFIER_LENGTH]);
        if iden != "rustdesk" {
            panic!("bin file is not valid!");
        }
        base += IDENTIFIER_LENGTH;
        loop {
            iden = String::from_utf8_lossy(&BIN_DATA[base..base + IDENTIFIER_LENGTH]);
            if iden == "rustdesk" {
                base += IDENTIFIER_LENGTH;
                break;
            }
            // start reading
            let mut offset = 0;
            let path_length = u32::from_be_bytes([
                BIN_DATA[base + offset],
                BIN_DATA[base + offset + 1],
                BIN_DATA[base + offset + 2],
                BIN_DATA[base + offset + 3],
            ]) as usize;
            offset += LENGTH;
            let path =
                String::from_utf8_lossy(&BIN_DATA[base + offset..base + offset + path_length])
                    .to_string();
            offset += path_length;
            // file sz
            let file_length = u32::from_be_bytes([
                BIN_DATA[base + offset],
                BIN_DATA[base + offset + 1],
                BIN_DATA[base + offset + 2],
                BIN_DATA[base + offset + 3],
            ]) as usize;
            offset += LENGTH;
            let raw = &BIN_DATA[base + offset..base + offset + file_length];
            offset += file_length;
            // md5
            let md5 = &BIN_DATA[base + offset..base + offset + MD5_LENGTH];
            offset += MD5_LENGTH;
            parsed.push(BinaryData {
                md5_code: md5,
                raw: raw,
                path: path,
            });
            base += offset;
        }
        // executable
        let executable = String::from_utf8_lossy(&BIN_DATA[base..]).to_string();
        (parsed, executable)
    }

    #[cfg(linux)]
    pub fn configure_permission(&self, prefix: &Path) {
        use std::os::unix::prelude::PermissionsExt;

        let exe_path = prefix.join(&self.exe);
        if exe_path.exists() {
            if let Ok(f) = File::open(exe_path) {
                if let Ok(meta) = f.metadata() {
                    let mut permissions = meta.permissions();
                    permissions.set_mode(0o755);
                    f.set_permissions(permissions).ok();
                }
            }
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::io::Write;

    pub(crate) fn file(path: &str, content: &[u8]) -> BinaryData {
        let mut raw = Vec::new();
        brotli::CompressorWriter::new(&mut raw, BUF_SIZE, 5, 20)
            .write_all(content)
            .unwrap();
        let md5_code = format!("{:x}", md5::compute(content));
        BinaryData {
            md5_code: Box::leak(md5_code.into_bytes().into_boxed_slice()),
            raw: Box::leak(raw.into_boxed_slice()),
            path: path.to_owned(),
        }
    }

    #[test]
    fn qrd_unpack_says_when_a_file_was_not_written() {
        let d = std::env::temp_dir().join(format!("qrd-unpack-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        let f = file("data/a.bin", b"new");
        f.write_to_file(&d).unwrap();
        assert_eq!(fs::read(d.join("data/a.bin")).unwrap(), b"new");
        // An old file is replaced, the same one is left.
        fs::write(d.join("data/a.bin"), b"old").unwrap();
        f.write_to_file(&d).unwrap();
        f.write_to_file(&d).unwrap();
        assert_eq!(fs::read(d.join("data/a.bin")).unwrap(), b"new");
        // Something is in the way.
        fs::create_dir_all(d.join("b.bin")).unwrap();
        assert!(file("b.bin", b"x").write_to_file(&d).is_err());
        assert!(file("data/a.bin/c", b"x").write_to_file(&d).is_err());
        // The package itself is damaged: nothing is written.
        let mut bad = file("c.bin", b"content");
        bad.md5_code = b"0123";
        assert!(bad.write_to_file(&d).is_err());
        assert!(!d.join("c.bin").exists());
        let mut cut = file("c.bin", &[7u8; 5000]);
        cut.raw = &cut.raw[..cut.raw.len() / 2];
        assert!(cut.write_to_file(&d).is_err());
        assert!(!d.join("c.bin").exists());
        fs::remove_dir_all(&d).unwrap();
    }
}
