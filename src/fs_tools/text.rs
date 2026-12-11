use std::borrow::Cow;
use std::fs::File;
use std::io::{ErrorKind, Read};

use anyhow::{Context, Result, bail, ensure};
use serde_json::{Value, json};

const BLOCK: usize = 8192;
const PREVIEW_BYTES: usize = 4096;

pub(super) fn read(
    file: File,
    path: &str,
    offset: usize,
    limit: usize,
    max_bytes: usize,
) -> Result<Value> {
    read_stream(file, path, offset, limit, max_bytes)
}

fn read_stream(
    mut input: impl Read,
    path: &str,
    offset: usize,
    limit: usize,
    max_bytes: usize,
) -> Result<Value> {
    let skip = offset.checked_sub(1).context("offset must be at least 1")? as u64;
    let mut content = String::new();
    let mut buf = [0; BLOCK + 3];
    let (mut carry, mut bytes, mut complete_lines) = (0usize, 0u64, 0u64);
    let (mut partial_line, mut truncated) = (false, false);
    loop {
        let n = match input.read(&mut buf[carry..carry + BLOCK]) {
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            res => res.with_context(|| format!("reading {path}"))?,
        };
        if n == 0 {
            ensure!(carry == 0, "incomplete UTF-8 at end of {path}");
            break;
        }
        let probe = n.min((BLOCK as u64).saturating_sub(bytes) as usize);
        ensure!(
            !buf[carry..carry + probe].contains(&0),
            "binary file (NUL in first 8 KiB): {path}"
        );
        bytes += n as u64;
        let end = carry + n;
        let valid = match std::str::from_utf8(&buf[..end]) {
            Ok(text) => text,
            Err(e) if e.error_len().is_none() => std::str::from_utf8(&buf[..e.valid_up_to()])?,
            Err(_) => bail!("invalid UTF-8 in {path}"),
        };
        for piece in valid.split_inclusive('\n') {
            if !truncated && complete_lines >= skip {
                if complete_lines - skip >= limit as u64 {
                    truncated = true;
                } else {
                    let take =
                        piece.floor_char_boundary((max_bytes - content.len()).min(piece.len()));
                    content.push_str(&piece[..take]);
                    truncated = take < piece.len();
                }
            }
            partial_line = !piece.ends_with('\n');
            complete_lines += u64::from(!partial_line);
        }
        // A UTF-8 scalar can leave up to three pending bytes between reads.
        let used = valid.len();
        buf.copy_within(used..end, 0);
        carry = end - used;
    }
    Ok(json!({
        "path": path, "total_lines": complete_lines + u64::from(partial_line),
        "offset": offset, "returned_lines": content.lines().count(),
        "truncated": truncated || (max_bytes > 0 && content.len() == max_bytes), "content": content,
    }))
}

fn lf(text: &str) -> Cow<'_, str> {
    if text.contains("\r\n") {
        Cow::Owned(text.replace("\r\n", "\n"))
    } else {
        Cow::Borrowed(text)
    }
}

fn visit_edits(
    original: &str,
    old: &str,
    new: &str,
    replace_all: bool,
    mut visit: impl FnMut(usize, usize, &str) -> Result<()>,
) -> Result<usize> {
    ensure!(!old.is_empty(), "old text must not be empty");
    let (haystack, needle) = (lf(original), lf(old));
    let mut matches = haystack.match_indices(needle.as_ref()).peekable();
    let first = matches.next().context("oldText matched 0 times")?;
    if !replace_all && matches.peek().is_some() {
        bail!(
            "oldText matched {} times; provide more surrounding context or set replaceAll: true",
            1 + matches.count()
        );
    }

    // Translate monotonically increasing normalized offsets back to original byte ranges.
    let mut removed = original.match_indices("\r\n").peekable();
    let mut delta = 0;
    let mut raw_offset = |pos: usize| {
        while removed.next_if(|&(raw, _)| raw - delta < pos).is_some() {
            delta += 1;
        }
        pos + delta
    };
    let mut endings = original.match_indices('\n').peekable();
    let mut last_ending = None;
    let replacement = lf(new);
    let mut crlf_replacement = None;
    let mut count = 0;
    for (pos, matched) in std::iter::once(first).chain(matches) {
        let start = raw_offset(pos);
        let end = raw_offset(pos + matched.len());
        while let Some((i, _)) = endings.next_if(|&(i, _)| i < start) {
            last_ending = Some(i);
        }
        let ending = endings.peek().map(|&(i, _)| i).or(last_ending);
        let insert = match ending {
            Some(i) if original[..i].ends_with('\r') => crlf_replacement
                .get_or_insert_with(|| replacement.replace('\n', "\r\n"))
                .as_str(),
            Some(_) => replacement.as_ref(),
            None => new,
        };
        visit(start, end, insert)?;
        count += 1;
    }
    Ok(count)
}

pub(super) struct EditPlan {
    pub bytes: u64,
    pub replacements: usize,
    pub preview: String,
}

pub(super) fn plan_edit(original: &str, old: &str, new: &str, all: bool) -> Result<EditPlan> {
    let mut bytes = original.len() as u64;
    let mut preview = String::new();
    let replacements = visit_edits(original, old, new, all, |start, end, insert| {
        bytes = (bytes - (end - start) as u64)
            .checked_add(insert.len() as u64)
            .context("edit output too large")?;
        if preview.is_empty() {
            let line = 1 + original[..start].bytes().filter(|&b| b == b'\n').count();
            let line_start = original[..start].rfind('\n').map_or(0, |i| i + 1);
            let begin = original.ceil_char_boundary(line_start.max(start.saturating_sub(80)));
            let prefix = &original[begin..start];
            let excerpt = |part: &str| {
                let cap = (PREVIEW_BYTES - 64) / 2;
                let end = part.floor_char_boundary(cap.min(part.len()));
                let snippet = format!(
                    "{prefix}{}{}",
                    &part[..end],
                    if end < part.len() { "…" } else { "" }
                );
                if snippet.is_empty() {
                    format!("{line}: (empty)")
                } else {
                    numbered(&snippet, line, cap)
                }
            };
            preview = format!(
                "First match before:\n{}\nAfter:\n{}",
                excerpt(&original[start..end]),
                excerpt(insert)
            );
        }
        Ok(())
    })?;
    Ok(EditPlan {
        bytes,
        replacements,
        preview,
    })
}

pub(super) fn apply_edit(
    mut output: impl std::io::Write,
    original: &str,
    old: &str,
    new: &str,
    all: bool,
) -> Result<()> {
    let mut cursor = 0;
    visit_edits(original, old, new, all, |start, end, insert| {
        output.write_all(&original.as_bytes()[cursor..start])?;
        output.write_all(insert.as_bytes())?;
        cursor = end;
        Ok(())
    })?;
    output.write_all(&original.as_bytes()[cursor..])?;
    output.flush()?;
    Ok(())
}

fn numbered(text: &str, first: usize, cap: usize) -> String {
    let mut out = String::new();
    for (i, line) in text.lines().enumerate() {
        let label = format!("{}: ", first + i);
        for part in [if i == 0 { "" } else { "\n" }, &label, line] {
            let room = cap - out.len();
            if part.len() > room {
                out.push_str(&part[..part.floor_char_boundary(room)]);
                out.truncate(out.floor_char_boundary(cap - '…'.len_utf8()));
                out.push('…');
                return out;
            }
            out.push_str(part);
        }
    }
    out
}

pub(super) fn preview(content: &str) -> String {
    numbered(content, 1, PREVIEW_BYTES)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn split_utf8_and_limits() {
        let s = format!("{}😀\r\nlast", "x".repeat(BLOCK - 1));
        let run = |offset, limit, max| read_stream(s.as_bytes(), "p", offset, limit, max).unwrap();
        let v = run(1, 1, BLOCK);
        assert_eq!(v["content"], "x".repeat(BLOCK - 1));
        assert_eq!(v["truncated"], true);
        assert_eq!(v["total_lines"], 2);
        assert_eq!(v["returned_lines"], 1);
        let v = run(2, 1, 4);
        assert_eq!(v["content"], "last");
        assert_eq!(v["truncated"], true); // exactly at the byte cap
        let v = run(usize::MAX, usize::MAX, 0);
        assert_eq!(v["content"], "");
        assert_eq!(v["returned_lines"], 0);
        assert_eq!(v["truncated"], false);
    }

    #[test]
    fn one_based_offset_and_page_metadata() {
        let run = |offset| read_stream(&b"first\r\n\nlast\n"[..], "p", offset, 2, usize::MAX);
        assert!(run(0).is_err());
        assert_eq!(
            run(1).unwrap(),
            json!({
                "path": "p", "total_lines": 3, "offset": 1, "returned_lines": 2,
                "truncated": true, "content": "first\r\n\n"
            })
        );
        assert_eq!(
            run(2).unwrap(),
            json!({
                "path": "p", "total_lines": 3, "offset": 2, "returned_lines": 2,
                "truncated": false, "content": "\nlast\n"
            })
        );
    }

    #[test]
    fn validates_beyond_returned_content() {
        let mut bytes = vec![b'a'; BLOCK + 1];
        bytes[BLOCK] = 0;
        let run = |b: &[u8]| read_stream(b, "p", 1, 0, 0);
        assert!(run(&bytes).is_ok());
        bytes[BLOCK - 1] = 0;
        assert!(run(&bytes).is_err());
        assert!(run(b"ok\n\xff").is_err());
        assert!(run(b"ok\n\xf0\x9f").is_err());
    }

    #[test]
    fn replacements_preserve_local_endings_and_unmatched_bytes() {
        let s = "unchanged\rA\r\nB\r\nmiddle\nA\nB\nend";
        assert!(plan_edit(s, "A\nB", "new", false).is_err());
        let EditPlan {
            bytes,
            replacements: n,
            preview: shown,
        } = plan_edit(s, "A\nB", "X\r\nY", true).unwrap();
        let mut out = Vec::new();
        apply_edit(&mut out, s, "A\nB", "X\r\nY", true).unwrap();
        assert_eq!(out.len() as u64, bytes);
        let out = String::from_utf8(out).unwrap();
        assert_eq!(out, "unchanged\rX\r\nY\r\nmiddle\nX\nY\nend");
        assert_eq!(n, 2);
        assert!(shown.contains("2: B") && shown.contains("2: Y"));
        assert!(plan_edit(s, "", "x", true).is_err());
        assert!(plan_edit(s, "absent", "x", false).is_err());
    }

    #[test]
    fn large_expansions_are_only_measured_before_approval() {
        let input = "x".repeat(65536);
        let plan = plan_edit(&input, "x", &input, true).unwrap();
        assert_eq!(plan.bytes, 1u64 << 32);
        assert_eq!(plan.replacements, input.len());
        assert!(plan.preview.len() <= PREVIEW_BYTES);
    }

    #[test]
    fn previews_bound_numbering_and_multibyte_text() {
        let s = "😀".repeat(8192);
        let p = preview(&s);
        assert!(p.len() <= PREVIEW_BYTES && p.ends_with('…'));
        let p = plan_edit(&format!("prefix\n{s}old"), "old", &s, false)
            .unwrap()
            .preview;
        assert!(p.len() <= PREVIEW_BYTES && p.contains("2: ") && p.contains("old"));
    }
}
