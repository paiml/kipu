// SPDX-License-Identifier: Apache-2.0
//! Helpers for `kipu smoke`: the files of a push, generated in chunks from a seeded generator,
//! streaming comparison of files and ranges, and a scratch directory that is removed on drop.

use std::fs::{self, File};
use std::io::{self, BufWriter, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{bail, Context as _, Result};

/// Bytes generated, written, read or compared at a time. Files are never held whole.
pub(crate) const CHUNK: usize = 1024 * 1024;
/// Length of the small file that every push carries.
pub(crate) const SMALL_LEN: u64 = 1024;
/// Repository path of the small file.
pub(crate) const SMALL: &str = "small.txt";
/// Repository path of the large file, whose size comes from `--large-mib`.
pub(crate) const LARGE: &str = "large.bin";
/// Repository path of the empty file, which sits in a nested directory.
pub(crate) const EMPTY: &str = "nested/dir/empty.txt";
/// Repository path of the document that holds the run id.
pub(crate) const RUN: &str = "run.json";
/// Every file of a push, in the order they are written.
pub(crate) const SOURCE_FILES: [&str; 4] = [SMALL, LARGE, EMPTY, RUN];

/// A splitmix64 generator. Deterministic and fast; it only has to make content that is unlikely
/// to repeat, so that digests differ between runs and between files.
#[derive(Debug, Clone)]
pub(crate) struct Prng(u64);

impl Prng {
    /// A generator that starts from `seed`.
    pub(crate) fn new(seed: u64) -> Self {
        Self(seed)
    }

    /// The next 64 bits of the stream.
    pub(crate) fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    /// Overwrite `buf` with the next bytes of the stream.
    pub(crate) fn fill(&mut self, buf: &mut [u8]) {
        for chunk in buf.chunks_mut(8) {
            let word = self.next_u64().to_le_bytes();
            chunk.copy_from_slice(&word[..chunk.len()]);
        }
    }
}

/// Write `len` pseudo-random bytes to `path`, generated and written one chunk at a time.
pub(crate) fn write_random_file(path: &Path, len: u64, seed: u64) -> Result<()> {
    let mut writer = BufWriter::new(File::create(path)?);
    let mut rng = Prng::new(seed);
    let mut buf = vec![0u8; CHUNK];
    let mut written: u64 = 0;
    while written < len {
        let take = usize::try_from(len - written).map_or(CHUNK, |left| left.min(CHUNK));
        rng.fill(&mut buf[..take]);
        writer.write_all(&buf[..take])?;
        written = written.saturating_add(u64::try_from(take).unwrap_or(u64::MAX));
    }
    writer.flush()?;
    Ok(())
}

/// A new run id: the current time in nanoseconds, so every run pushes content that differs. Two
/// calls never return the same id, even on a clock that ticks more coarsely than a nanosecond.
pub(crate) fn new_run_id() -> u64 {
    static LAST: AtomicU64 = AtomicU64::new(0);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |since| since.as_nanos());
    let now = u64::try_from(nanos).unwrap_or(u64::MAX);
    let mut last = LAST.load(Ordering::Relaxed);
    loop {
        let next = now.max(last.saturating_add(1));
        match LAST.compare_exchange_weak(last, next, Ordering::Relaxed, Ordering::Relaxed) {
            Ok(_) => return next,
            Err(seen) => last = seen,
        }
    }
}

/// The contents of `run.json` for a run and a step of that run.
pub(crate) fn run_document(run_id: u64, step: u32) -> String {
    format!("{{\"run_id\":\"{run_id}\",\"step\":{step}}}\n")
}

/// Write the four files of a push into `dir`: `small.txt`, `large.bin` of `large_mib` MiB, an empty
/// file in a nested directory, and `run.json`. The generator is seeded from the run id.
pub(crate) fn write_source(dir: &Path, run_id: u64, large_mib: u32) -> Result<()> {
    fs::create_dir_all(dir.join("nested/dir")).context("creating the source directory")?;
    let large_len = u64::from(large_mib) * 1024 * 1024;
    write_random_file(&dir.join(SMALL), SMALL_LEN, run_id)?;
    write_random_file(&dir.join(LARGE), large_len, run_id.wrapping_add(1))?;
    fs::write(dir.join(EMPTY), b"")?;
    fs::write(dir.join(RUN), run_document(run_id, 1))?;
    Ok(())
}

/// Read until `buf` is full or the reader ends. Returns how many bytes were read.
fn fill(reader: &mut impl Read, buf: &mut [u8]) -> io::Result<usize> {
    let mut filled = 0;
    while filled < buf.len() {
        match reader.read(&mut buf[filled..])? {
            0 => break,
            read => filled += read,
        }
    }
    Ok(filled)
}

/// Whether two files hold the same bytes, compared one chunk at a time.
pub(crate) fn files_equal(left: &Path, right: &Path) -> Result<bool> {
    let mut left = File::open(left)?;
    let mut right = File::open(right)?;
    let mut left_buf = vec![0u8; CHUNK];
    let mut right_buf = vec![0u8; CHUNK];
    loop {
        let read = fill(&mut left, &mut left_buf)?;
        if read != fill(&mut right, &mut right_buf)? || left_buf[..read] != right_buf[..read] {
            return Ok(false);
        }
        if read == 0 {
            return Ok(true);
        }
    }
}

/// Whether the file holds exactly `expected` starting at byte `offset`.
pub(crate) fn matches_at(path: &Path, offset: u64, expected: &[u8]) -> Result<bool> {
    let mut file = File::open(path)?;
    file.seek(SeekFrom::Start(offset))?;
    let mut buf = vec![0u8; CHUNK];
    for piece in expected.chunks(CHUNK) {
        let read = fill(&mut file, &mut buf[..piece.len()])?;
        if read != piece.len() || buf[..read] != piece[..] {
            return Ok(false);
        }
    }
    Ok(true)
}

/// Check that every file of a push under `copy` equals its source under `source`.
pub(crate) fn same_files(source: &Path, copy: &Path) -> Result<()> {
    for name in SOURCE_FILES {
        if !files_equal(&source.join(name), &copy.join(name))? {
            bail!("{name} differs from the pushed file");
        }
    }
    Ok(())
}

/// A directory under the system temporary directory. It and everything in it are removed when
/// the value is dropped, including when a step fails.
#[derive(Debug)]
pub(crate) struct Scratch {
    path: PathBuf,
}

impl Scratch {
    /// A new, empty directory whose name holds the process id, the time and `tag`.
    pub(crate) fn create(tag: &str) -> Result<Self> {
        let stamp = new_run_id();
        let name = format!("kipu-smoke-{}-{stamp}-{tag}", std::process::id());
        let path = std::env::temp_dir().join(name);
        fs::create_dir(&path).with_context(|| format!("creating {}", path.display()))?;
        Ok(Self { path })
    }

    /// The directory itself. Only the tests need it; the steps always join a name.
    #[cfg(test)]
    pub(crate) fn path(&self) -> &Path {
        &self.path
    }

    /// A path inside the directory. Nothing is created.
    pub(crate) fn join(&self, name: &str) -> PathBuf {
        self.path.join(name)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}
