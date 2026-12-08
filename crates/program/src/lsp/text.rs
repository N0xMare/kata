//! Line index over one document: the conversions between byte offsets, the
//! character columns starlark-rust's codemap reports, and the UTF-16 code-unit
//! columns the Language Server Protocol counts in.

use super::{Position, Range};

/// The byte offset of every line start of a document. A line ends at `\n`; a
/// `\r` before it stays part of the line's text, which no column computation
/// reaches past (it is the last character of the line).
pub(crate) struct LineIndex<'a> {
    text: &'a str,
    starts: Vec<usize>,
}

impl<'a> LineIndex<'a> {
    pub(crate) fn new(text: &'a str) -> Self {
        let mut starts = vec![0];
        starts.extend(
            text.bytes()
                .enumerate()
                .filter(|(_, b)| *b == b'\n')
                .map(|(i, _)| i + 1),
        );
        Self { text, starts }
    }

    pub(crate) fn line_count(&self) -> usize {
        self.starts.len()
    }

    /// The text of 0-based line `line`, without its `\n` (and without a `\r`
    /// before it). Empty past the last line.
    pub(crate) fn line(&self, line: usize) -> &'a str {
        let Some(&start) = self.starts.get(line) else {
            return "";
        };
        let end = self
            .starts
            .get(line + 1)
            .map_or(self.text.len(), |next| next - 1);
        self.text[start..end].trim_end_matches('\r')
    }

    /// The UTF-16 column of 0-based character column `char_col` on `line`,
    /// clamped to the line's end.
    pub(crate) fn utf16_col(&self, line: usize, char_col: usize) -> u32 {
        let units: usize = self
            .line(line)
            .chars()
            .take(char_col)
            .map(char::len_utf16)
            .sum();
        u32::try_from(units).unwrap_or(u32::MAX)
    }

    /// The LSP position of 0-based line `line`, character column `char_col`.
    pub(crate) fn position(&self, line: usize, char_col: usize) -> Position {
        Position {
            line: u32::try_from(line).unwrap_or(u32::MAX),
            character: self.utf16_col(line, char_col),
        }
    }

    /// The range from character column `char_col` on `line` spanning
    /// `char_len` characters, clamped to the line.
    pub(crate) fn range_on_line(&self, line: usize, char_col: usize, char_len: usize) -> Range {
        Range {
            start: self.position(line, char_col),
            end: self.position(line, char_col + char_len),
        }
    }

    /// The range of `line`'s text with leading whitespace skipped.
    pub(crate) fn trimmed_line_range(&self, line: usize) -> Range {
        let text = self.line(line);
        let indent = text.chars().take_while(|c| c.is_whitespace()).count();
        let len = text.chars().count();
        self.range_on_line(line, indent, len.saturating_sub(indent))
    }

    /// The range of the identifier that starts at character column `char_col`
    /// on `line` (at least one character wide, so a diagnostic stays visible).
    pub(crate) fn word_range(&self, line: usize, char_col: usize) -> Range {
        let len = self
            .line(line)
            .chars()
            .skip(char_col)
            .take_while(|c| is_ident_char(*c))
            .count();
        self.range_on_line(line, char_col, len.max(1))
    }

    /// The byte offset of an LSP position, clamped to the document. A
    /// character offset inside a surrogate pair resolves to the start of the
    /// character it splits.
    pub(crate) fn offset(&self, position: Position) -> usize {
        let line = position.line as usize;
        let Some(&start) = self.starts.get(line) else {
            return self.text.len();
        };
        let mut units = 0usize;
        let target = position.character as usize;
        for (byte, ch) in self.line(line).char_indices() {
            if units + ch.len_utf16() > target {
                return start + byte;
            }
            units += ch.len_utf16();
        }
        start + self.line(line).len()
    }

    /// The LSP position of byte offset `offset` (clamped to a char boundary at
    /// or before it).
    pub(crate) fn position_of_offset(&self, offset: usize) -> Position {
        let offset = offset.min(self.text.len());
        let line = self.starts.partition_point(|&s| s <= offset) - 1;
        let start = self.starts[line];
        let mut end = offset;
        while !self.text.is_char_boundary(end) {
            end -= 1;
        }
        let units: usize = self.text[start..end].chars().map(char::len_utf16).sum();
        Position {
            line: u32::try_from(line).unwrap_or(u32::MAX),
            character: u32::try_from(units).unwrap_or(u32::MAX),
        }
    }
}

pub(crate) fn is_ident_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || c == '_'
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn utf16_columns_count_astral_characters_as_two_units() {
        // `𝄞` is one char, four UTF-8 bytes and two UTF-16 units.
        let index = LineIndex::new("a𝄞b = 1\r\nnext");
        assert_eq!(index.line(0), "a𝄞b = 1");
        assert_eq!(index.utf16_col(0, 2), 3);
        let b = index.word_range(0, 2);
        assert_eq!((b.start.character, b.end.character), (3, 4));
        let at_b = index.offset(Position {
            line: 0,
            character: 3,
        });
        assert_eq!(&"a𝄞b = 1"[at_b..=at_b], "b");
        assert_eq!(
            index.position_of_offset(at_b),
            Position {
                line: 0,
                character: 3
            }
        );
        assert_eq!(index.line(1), "next");
        assert_eq!(index.line_count(), 2);
    }
}
