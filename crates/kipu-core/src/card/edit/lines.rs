// SPDX-License-Identifier: Apache-2.0
//! Finding the entries of a front matter block in its lines, and splicing new lines in place of
//! some of them. Lines that belong to no entry (comments, blank lines) are copied as they are.

use super::emit::Slot;

/// One top-level key with the lines it owns: from its key line to its last line with content.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Entry {
    /// Name of the key, `None` when the key is not a plain string.
    pub(super) name: Option<String>,
    /// Index of the key line.
    pub(super) start: usize,
    /// Index after the last line with content that belongs to the entry.
    pub(super) end: usize,
}

/// What happens to one entry when the block is rebuilt.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum Action {
    /// The lines stay as they are.
    Keep,
    /// These lines take the place of the entry.
    Replace(Vec<String>),
    /// The entry is removed.
    Drop,
}

/// Finds the entries of a block whose top-level keys are `names`, in order.
///
/// `None` when the number of key lines is not the number of names, which means the layout is not
/// one that the line rules can follow.
pub(super) fn entries(lines: &[&str], names: Vec<Option<String>>) -> Option<Vec<Entry>> {
    let starts: Vec<usize> = lines
        .iter()
        .enumerate()
        .filter(|(_, line)| is_key_line(line))
        .map(|(index, _)| index)
        .collect();
    if starts.len() != names.len() {
        return None;
    }
    let found = starts
        .into_iter()
        .zip(names)
        .map(|(start, name)| Entry {
            name,
            start,
            end: region_end(lines, start),
        })
        .collect();
    Some(found)
}

/// A line that starts a top-level entry: not blank, not indented, not a comment, not a list item.
fn is_key_line(line: &str) -> bool {
    !line.trim().is_empty() && !line.starts_with([' ', '\t', '#']) && !is_item(line)
}

/// A top-level block list item, written as `- value` at the left margin.
fn is_item(line: &str) -> bool {
    line.starts_with("- ") || line.trim_end() == "-"
}

/// A line with something other than white space or a comment.
fn is_content(line: &str) -> bool {
    let trimmed = line.trim_start();
    !trimmed.is_empty() && !trimmed.starts_with('#')
}

/// The index after the last content line of the entry that starts at `start`.
///
/// Indented lines, blank lines and left-margin list items belong to the entry. A left-margin
/// comment or the next key ends it. Blank lines and comments after the last content line do not
/// belong to it, so they stay when the entry is replaced.
fn region_end(lines: &[&str], start: usize) -> usize {
    let mut end = start + 1;
    for (index, line) in lines.iter().enumerate().skip(start + 1) {
        if line.starts_with('#') || is_key_line(line) {
            break;
        }
        if is_content(line) {
            end = index + 1;
        }
    }
    end
}

/// Decides what each entry becomes, and which lines are added after the last entry.
///
/// `changed` lists the keys whose values differ from the file. A changed key keeps its place: its
/// first entry takes the new lines and later duplicates are removed. A changed key with no entry
/// is appended in the order of `slots`.
pub(super) fn plan(
    entries: &[Entry],
    slots: &[Slot],
    changed: &[&str],
) -> (Vec<Action>, Vec<String>) {
    let mut done: Vec<&str> = Vec::new();
    let actions = entries
        .iter()
        .map(|entry| plan_entry(entry, slots, changed, &mut done))
        .collect();
    let appended = slots
        .iter()
        .filter(|slot| changed.contains(&slot.key) && !done.contains(&slot.key))
        .flat_map(|slot| slot.lines.iter().cloned())
        .collect();
    (actions, appended)
}

fn plan_entry<'e>(
    entry: &'e Entry,
    slots: &[Slot],
    changed: &[&str],
    done: &mut Vec<&'e str>,
) -> Action {
    let Some(name) = entry.name.as_deref().filter(|name| changed.contains(name)) else {
        return Action::Keep;
    };
    if done.contains(&name) {
        return Action::Drop;
    }
    done.push(name);
    match slots.iter().find(|slot| slot.key == name) {
        Some(slot) if !slot.lines.is_empty() => Action::Replace(slot.lines.clone()),
        _ => Action::Drop,
    }
}

/// The block's text with each entry acted on, and `appended` after the last entry.
///
/// With no entries the appended lines follow every line of the block.
pub(super) fn rebuild(
    lines: &[&str],
    entries: &[Entry],
    actions: &[Action],
    appended: &[String],
) -> String {
    let split_at = entries.last().map_or(lines.len(), |entry| entry.end);
    let mut out = String::new();
    let mut cursor = 0;
    for (entry, action) in entries.iter().zip(actions) {
        push_lines(&mut out, lines.get(cursor..entry.start).unwrap_or_default());
        match action {
            Action::Keep => {
                push_lines(
                    &mut out,
                    lines.get(entry.start..entry.end).unwrap_or_default(),
                );
            }
            Action::Replace(new) => out.extend(new.iter().map(String::as_str)),
            Action::Drop => {}
        }
        cursor = entry.end;
    }
    push_lines(&mut out, lines.get(cursor..split_at).unwrap_or_default());
    out.extend(appended.iter().map(String::as_str));
    push_lines(&mut out, lines.get(split_at..).unwrap_or_default());
    out
}

fn push_lines(out: &mut String, lines: &[&str]) {
    for line in lines {
        out.push_str(line);
    }
}
