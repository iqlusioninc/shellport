//! Map native keyboard events to the small xterm vocabulary supported by
//! ShellGuard. A repaint may change cursor and paste modes without changing
//! a single visible cell, so always consult the last decoded modes.

use crate::display::Modes;
use zeroize::Zeroizing;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Key {
    Text(String),
    Enter,
    Escape,
    Tab,
    Backspace,
    Delete,
    Insert,
    Left,
    Right,
    Up,
    Down,
    PageUp,
    PageDown,
    Home,
    End,
    Function(u8),
}

impl Key {
    pub(crate) fn encode(
        self,
        modes: Modes,
        ctrl: bool,
        alt: bool,
        shift: bool,
    ) -> Option<Zeroizing<Vec<u8>>> {
        use Key::*;
        let mut out = Zeroizing::new(Vec::new());
        if alt && matches!(self, Enter | Escape | Tab | Backspace) {
            out.push(0x1b);
        }
        match self {
            Text(text) => {
                let text = Zeroizing::new(text);
                out.reserve(text.len() + usize::from(alt));
                if alt {
                    out.push(0x1b);
                }
                if ctrl && text.len() == 1 {
                    let c = text.as_bytes()[0].to_ascii_uppercase();
                    out.push(match c {
                        b'@'..=b'_' => c & 31,
                        b' ' | b'2' => 0,
                        b'3'..=b'7' => c - b'3' + 27,
                        b'?' | b'8' => 127,
                        _ => c,
                    });
                } else {
                    out.extend_from_slice(text.as_bytes());
                }
            }
            Enter => out.push(b'\r'),
            Escape => out.push(0x1b),
            Tab if shift => out.extend_from_slice(b"\x1b[Z"),
            Tab => out.push(b'\t'),
            Backspace => out.push(if ctrl { 8 } else { 127 }),
            other => {
                // xterm's modifier number is 1 plus shift, alt and ctrl bits.
                let m = 1 + u8::from(shift) + 2 * u8::from(alt) + 4 * u8::from(ctrl);
                let code = match other {
                    Up => "A",
                    Down => "B",
                    Right => "C",
                    Left => "D",
                    Home => "H",
                    End => "F",
                    Insert => "2",
                    Delete => "3",
                    PageUp => "5",
                    PageDown => "6",
                    Function(f @ 1..=12) => [
                        "P", "Q", "R", "S", "15", "17", "18", "19", "20", "21", "23", "24",
                    ][usize::from(f - 1)],
                    _ => return None,
                };
                let tilde = code.as_bytes()[0].is_ascii_digit();
                if tilde {
                    out.extend_from_slice(b"\x1b[");
                    out.extend_from_slice(code.as_bytes());
                    if m != 1 {
                        out.extend_from_slice(format!(";{m}").as_bytes());
                    }
                    out.push(b'~');
                } else {
                    if m != 1 {
                        out.extend_from_slice(format!("\x1b[1;{m}").as_bytes());
                    } else if modes.cursor || matches!(other, Function(_)) {
                        out.extend_from_slice(b"\x1bO");
                    } else {
                        out.extend_from_slice(b"\x1b[");
                    }
                    out.extend_from_slice(code.as_bytes());
                }
            }
        }
        (!out.is_empty()).then_some(out)
    }
}

/// Reject the whole paste if a control character could end a bracketed
/// paste or become an unrequested terminal command. Do not truncate UTF-8.
pub(crate) struct Paste(Zeroizing<String>);

impl Paste {
    pub fn new(text: &str) -> Option<Self> {
        if text.is_empty()
            || text.len() > 65536
            || text
                .chars()
                .any(|c| c.is_control() && !matches!(c, '\n' | '\t' | '\r'))
        {
            return None;
        }
        Some(Self(Zeroizing::new(text.to_owned())))
    }

    pub fn multiline(&self) -> bool {
        self.0.contains(['\n', '\r'])
    }

    // Describe the clipboard read without copying any of its text into
    // the display. The encoder sends one Return for CRLF, CR or LF.
    pub fn counts(&self) -> (usize, usize) {
        let pairs = self.0.matches("\r\n").count();
        (self.0.len(), self.0.matches(['\r', '\n']).count() - pairs)
    }

    pub fn encode(&self, bracketed: bool) -> Zeroizing<Vec<u8>> {
        let text = &self.0;
        let mut bytes = Zeroizing::new(Vec::with_capacity(text.len() + 12));
        if bracketed {
            bytes.extend_from_slice(b"\x1b[200~");
        }
        let mut cr = false;
        for b in text.bytes() {
            if !(cr && b == b'\n') {
                bytes.push(if b == b'\n' { b'\r' } else { b });
            }
            cr = b == b'\r';
        }
        if bracketed {
            bytes.extend_from_slice(b"\x1b[201~");
        }
        bytes
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn meta_and_digit_chords() {
        for (digit, byte) in b"2345678".iter().zip([0, 27, 28, 29, 30, 31, 127]) {
            let key = Key::Text(char::from(*digit).to_string());
            assert_eq!(
                key.encode(Modes::default(), true, false, false)
                    .unwrap()
                    .as_slice(),
                [byte]
            );
        }
        assert_eq!(
            Key::Backspace
                .encode(Modes::default(), false, true, false)
                .unwrap()
                .as_slice(),
            b"\x1b\x7f"
        );
    }

    #[test]
    fn paste_limits_apply_to_complete_utf8_bytes() {
        let max = "🙂".repeat(16 * 1024);
        assert!(Paste::new(&max).is_some());
        assert!(Paste::new(&(max + "a")).is_none());
        for control in ['\0', '\x1b', '\x7f', '\u{9b}'] {
            assert!(Paste::new(&format!("before{control}after")).is_none());
        }
    }

    #[test]
    fn encoding_tracks_remote_modes() {
        let mut modes = Modes::default();
        assert_eq!(
            &**Key::Up.encode(modes, false, false, false).unwrap(),
            b"\x1b[A"
        );
        modes.cursor = true;
        assert_eq!(
            &**Key::Up.encode(modes, false, false, false).unwrap(),
            b"\x1bOA"
        );
        assert_eq!(
            &**Key::Left.encode(modes, true, false, false).unwrap(),
            b"\x1b[1;5D"
        );
        assert_eq!(
            &**Key::Text("c".into())
                .encode(modes, true, false, false)
                .unwrap(),
            b"\x03"
        );
        assert_eq!(
            &**Paste::new("a\r\nb").unwrap().encode(true),
            b"\x1b[200~a\rb\x1b[201~"
        );
        assert!(Paste::new("a\x1b[201~b").is_none());
    }
}
