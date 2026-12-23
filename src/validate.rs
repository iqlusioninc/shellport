//! Regression cases for the shared ShellGuard repaint grammar.

pub(crate) use shellguard::render::screen;

const SHOW: &str = "\x1b[?25h\x1b[m\x1b[H\x1b[J";
const HIDE: &str = "\x1b[?25l\x1b[m\x1b[H\x1b[J";

mod tests {
    use super::*;

    const NORMAL: &str = "\x1b>\x1b[?1l\x1b[?2004l";

    #[test]
    fn repaints_preserve_text_colors_and_modes() {
        for frame in [
            format!("{SHOW}{NORMAL}"),
            format!("{HIDE}界e\u{301}\r\n\x1b[31;104;1mready\x1b[m\x1b=\x1b[?1h\x1b[?2004h"),
            format!("{SHOW}\x1b[38;2;255;0;1;48;2;1;2;3;22;23;24;27m\x1b[39;48;5;220m{NORMAL}"),
            format!("{SHOW}{}\x1b[80;200H{NORMAL}", "a".repeat(200 * 80)),
            format!("{SHOW}\x1b[C\x1b[20C\x1b[K\x1b[3X\n \x1b7\x08\x1b[X\x1b8\x1b[H{NORMAL}"),
        ] {
            assert_eq!(screen(frame.as_bytes()).unwrap(), frame);
        }
    }

    #[test]
    fn reject_the_entire_frame_on_invalid_text_or_control() {
        for body in [
            "\x00",
            "\u{9b}",
            "\x7f",
            "\r",
            "\x1b",
            "\x1b]",
            "\x1bP",
            "\x1b8",
            "\x1b[?1l",
            "\x1b[?1049h",
            "\x1b[1;201H",
            "\x1b[81;1H",
            "\x1b[201X",
            "\x1b[38;2;1;2m",
            "\x1b[48;5;256m",
            "\x1b[6n",
            "\x1b[1;;4m",
        ] {
            let frame = format!("{SHOW}valid prefix{body}{NORMAL}");
            assert!(screen(frame.as_bytes()).is_err(), "{body:?}");
        }
        let invalid = [SHOW.as_bytes(), b"\xff", NORMAL.as_bytes()].concat();
        assert!(screen(&invalid).is_err());
        assert!(screen(SHOW.as_bytes()).is_err());
        assert!(screen(NORMAL.as_bytes()).is_err());
    }
}
