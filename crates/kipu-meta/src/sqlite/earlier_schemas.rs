// SPDX-License-Identifier: Apache-2.0
//! Databases as an earlier version left them, for the tests of single migrations.

use std::fs;
use std::path::Path;

/// Copy the migrations numbered below `version` to `dir`, so a migrator can apply only them.
pub(super) fn write_migrations_before(version: u32, dir: &Path) {
    let all = Path::new(env!("CARGO_MANIFEST_DIR")).join("migrations");
    for entry in fs::read_dir(all).expect("list the migrations") {
        let path = entry.expect("read an entry").path();
        let name = path.file_name().and_then(|name| name.to_str());
        let name = name.expect("a migration has a name");
        let number: u32 = name[..4].parse().expect("a migration starts with a number");
        if number < version {
            fs::copy(&path, dir.join(name)).expect("copy a migration");
        }
    }
}
