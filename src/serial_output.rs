//! Fixed storage for asynchronous logs while the shell owns serial framing.

const CAPACITY: usize = 4096;
const MAX_LINE: usize = 512;
const LONG_LINE: &[u8] = b"\r\n[serial log line truncated]\r\n";
const PARTIAL_LINE: &[u8] = b"\r\n[serial log fragment ended]\r\n";
const OVERFLOW: &[u8] = b"\r\n[serial log overflow; output dropped]\r\n";

// Only the kernel scheduler supplies these labels (at most eight NICs).
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Source {
    pub interface: usize,
    pub role: &'static str,
}

struct Fragment {
    bytes: [u8; 40],
    len: usize,
}

impl Fragment {
    fn extend(&mut self, bytes: &[u8]) {
        self.bytes[self.len..self.len + bytes.len()].copy_from_slice(bytes);
        self.len += bytes.len();
    }

    fn bytes(&self) -> &[u8] {
        &self.bytes[..self.len]
    }
}

pub struct Logs {
    bytes: [u8; CAPACITY],
    head: usize,
    length: usize,
    overflow: bool,
    line_length: usize,
    discard_line: bool,
    source: Option<Source>,
}
impl Logs {
    pub const fn new() -> Self {
        Self {
            bytes: [0; CAPACITY],
            head: 0,
            length: 0,
            overflow: false,
            line_length: 0,
            discard_line: false,
            source: None,
        }
    }

    /// Bound both storage and the time one newline-free writer can prevent
    /// the shell from accepting input. Loss is always visibly delimited.
    pub fn push(&mut self, byte: u8) {
        if self.overflow {
            return;
        }
        if self.discard_line {
            if byte == b'\n' {
                self.discard_line = false;
            }
            return;
        }
        if byte == b'\n' {
            self.line_length = 0;
        } else if self.line_length == MAX_LINE {
            self.line_length = 0;
            self.discard_line = true;
            self.marker(LONG_LINE);
            return;
        } else {
            self.line_length += 1;
        }
        self.push_raw(byte);
    }

    /// Keep a kernel message separate from an unfinished service record.
    pub fn finish_service_line(&mut self) -> bool {
        if self.source.take().is_none() {
            return false;
        }
        self.marker(b"\r\n");
        self.line_length = 0;
        true
    }

    /// One input unit is a single byte for stdout/stderr or a complete UTF-8
    /// scalar for SYS_LOG, so a retry always begins at a valid input boundary.
    /// On backpressure neither the queue nor its attribution state changes.
    pub fn try_push_service(&mut self, source: Source, unit: &[u8]) -> bool {
        debug_assert!((1..=4).contains(&unit.len()));
        if self.overflow {
            return false;
        }
        let mut encoded = Fragment {
            bytes: [0; 40],
            len: 0,
        };
        let newline = unit == b"\n";
        for &byte in unit {
            match byte {
                b'\n' => encoded.extend(b"\r\n"),
                b'\\' => encoded.extend(b"\\\\"),
                b' '..=b'~' => encoded.extend(&[byte]),
                _ => {
                    let hex = b"0123456789abcdef";
                    encoded.extend(&[
                        b'\\',
                        b'x',
                        hex[(byte >> 4) as usize],
                        hex[(byte & 15) as usize],
                    ]);
                }
            }
        }
        let mut fragment = Fragment {
            bytes: [0; 40],
            len: 0,
        };
        let mut line_length = self.line_length;
        if self.source != Some(source) || (!newline && line_length + encoded.len > MAX_LINE) {
            if line_length != 0 {
                fragment.extend(b"\r\n");
            }
            let label_start = fragment.len;
            fragment.extend(b"[eth");
            fragment.extend(&[b'0' + source.interface as u8, b' ']);
            fragment.extend(source.role.as_bytes());
            fragment.extend(b"] ");
            line_length = fragment.len - label_start;
        }
        fragment.extend(encoded.bytes());
        if fragment.len > CAPACITY - self.length {
            return false;
        }
        self.marker(fragment.bytes());
        self.discard_line = false;
        if newline {
            self.source = None;
            self.line_length = 0;
        } else {
            self.source = Some(source);
            self.line_length = line_length + encoded.len;
        }
        true
    }

    /// Direct UART mode drains actual bytes without closing a partial line
    /// between the individual writes made by Rust's formatting machinery.
    pub fn buffered(&self) -> Option<u8> {
        (self.length != 0).then(|| self.bytes[self.head])
    }

    fn push_raw(&mut self, byte: u8) {
        if self.overflow {
            return;
        }
        if self.length == CAPACITY {
            self.overflow = true;
            return;
        }
        self.bytes[(self.head + self.length) % CAPACITY] = byte;
        self.length += 1;
    }

    fn marker(&mut self, marker: &[u8]) {
        for byte in marker {
            self.push_raw(*byte);
        }
    }

    pub fn is_empty(&self) -> bool {
        self.length == 0 && !self.overflow && self.line_length == 0
    }

    /// Peeking is repeatable until pop acknowledges a successful UART write.
    pub fn peek(&mut self) -> Option<u8> {
        if self.length == 0 && self.overflow {
            self.overflow = false;
            self.line_length = 0;
            self.discard_line = false;
            self.source = None;
            self.marker(OVERFLOW);
        } else if self.length == 0 && self.line_length != 0 {
            // A writer that stops without a newline must not indefinitely own
            // framing. Close the fragment, then ignore its unfinished suffix.
            self.line_length = 0;
            self.discard_line = true;
            self.source = None;
            self.marker(PARTIAL_LINE);
        }
        self.buffered()
    }

    pub fn pop(&mut self) {
        assert!(self.length != 0);
        self.head = (self.head + 1) % CAPACITY;
        self.length -= 1;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn drain(logs: &mut Logs) -> Vec<u8> {
        let mut bytes = Vec::new();
        while let Some(byte) = logs.peek() {
            assert_eq!(logs.peek(), Some(byte), "peeking must not consume bytes");
            bytes.push(byte);
            logs.pop();
        }
        bytes
    }

    const WEB: Source = Source {
        interface: 0,
        role: "web",
    };
    const NET: Source = Source {
        interface: 1,
        role: "network",
    };

    fn write(logs: &mut Logs, source: Source, bytes: &[u8]) {
        for &byte in bytes {
            assert!(logs.try_push_service(source, &[byte]));
        }
    }

    #[test]
    fn service_controls_and_non_ascii_are_escaped_on_each_labelled_line() {
        let mut logs = Logs::new();
        write(&mut logs, WEB, b"one\x1b\r\n\xff\x00\\two\n");
        assert_eq!(
            drain(&mut logs),
            b"[eth0 web] one\\x1b\\x0d\r\n[eth0 web] \\xff\\x00\\\\two\r\n"
        );
    }

    #[test]
    fn fragmented_services_and_kernel_messages_keep_distinct_attribution() {
        let mut logs = Logs::new();
        write(&mut logs, WEB, b"par");
        write(&mut logs, WEB, b"tial");
        write(&mut logs, NET, b"peer");
        assert!(logs.finish_service_line());
        for &byte in b"kernel" {
            logs.push(byte);
        }
        write(&mut logs, NET, b"next\n");
        assert_eq!(
            drain(&mut logs),
            b"[eth0 web] partial\r\n[eth1 network] peer\r\nkernel\r\n[eth1 network] next\r\n"
        );
    }

    #[test]
    fn long_service_records_and_idle_fragments_get_fresh_labels() {
        let mut logs = Logs::new();
        write(&mut logs, WEB, &[b'x'; MAX_LINE]);
        let output = drain(&mut logs);
        let mut expected = b"[eth0 web] ".to_vec();
        expected.resize(MAX_LINE, b'x');
        expected.extend_from_slice(b"\r\n[eth0 web] ");
        expected.extend_from_slice(&[b'x'; b"[eth0 web] ".len()]);
        expected.extend_from_slice(PARTIAL_LINE);
        assert_eq!(output, expected);
        write(&mut logs, WEB, b"end\n");
        assert_eq!(drain(&mut logs), b"[eth0 web] end\r\n");
    }

    #[test]
    fn backpressure_preserves_complete_labels_escapes_and_newlines() {
        let mut logs = Logs::new();
        for _ in 0..CAPACITY - 1 {
            logs.push(b'\n');
        }
        assert!(!logs.try_push_service(WEB, &[0xff]));
        assert_eq!(drain(&mut logs), vec![b'\n'; CAPACITY - 1]);
        write(&mut logs, WEB, b"\xff\n");
        assert_eq!(drain(&mut logs), b"[eth0 web] \\xff\r\n");
    }

    #[test]
    fn backpressure_at_an_escape_or_newline_preserves_the_open_line() {
        let mut logs = Logs::new();
        // Leave one free slot after an attributed printable byte.
        for _ in 0..CAPACITY - b"[eth0 web] x".len() - 1 {
            logs.push(b'\n');
        }
        write(&mut logs, WEB, b"x");
        assert!(!logs.try_push_service(WEB, &[0x7f]));
        assert!(!logs.try_push_service(WEB, b"\n"));
        for _ in 0..4 {
            logs.pop();
        }
        write(&mut logs, WEB, &[0x7f]);
        assert!(!logs.try_push_service(WEB, b"\n"));
        logs.pop();
        write(&mut logs, WEB, b"\n");
        assert!(drain(&mut logs).ends_with(b"[eth0 web] x\\x7f\r\n"));
    }

    #[test]
    fn short_utf8_logs_can_resume_at_the_next_character() {
        let mut logs = Logs::new();
        // Five free slots could hold the first escaped byte of this four-byte
        // scalar. The text syscall must leave the entire scalar unaccepted.
        for _ in 0..CAPACITY - b"[eth0 web] x".len() - 5 {
            logs.push(b'\n');
        }
        write(&mut logs, WEB, b"x");
        let character = "🙂".as_bytes();
        assert!(!logs.try_push_service(WEB, character));
        for _ in 0..16 {
            logs.pop();
        }
        assert!(logs.try_push_service(WEB, character));
        write(&mut logs, WEB, b"\n");
        assert!(drain(&mut logs).ends_with(b"[eth0 web] x\\xf0\\x9f\\x99\\x82\r\n"));
    }

    #[test]
    fn all_service_bytes_have_an_unambiguous_printable_representation() {
        let mut logs = Logs::new();
        for byte in 0..=u8::MAX {
            write(&mut logs, WEB, &[byte]);
            let mut expected = b"[eth0 web] ".to_vec();
            match byte {
                b'\n' => {}
                b'\\' => expected.extend_from_slice(b"\\\\"),
                b' '..=b'~' => expected.push(byte),
                _ => expected.extend_from_slice(format!("\\x{byte:02x}").as_bytes()),
            }
            if byte != b'\n' {
                write(&mut logs, WEB, b"\n");
            }
            expected.extend_from_slice(b"\r\n");
            assert_eq!(drain(&mut logs), expected);
        }
    }

    #[test]
    fn preserves_bytes_across_backpressure_and_ring_wrap() {
        let mut logs = Logs::new();
        for round in 0..6 {
            let mut bytes: Vec<_> = (0..CAPACITY - 7)
                .map(|index| (index + round) as u8)
                .collect();
            bytes.push(b'\n');
            for byte in &bytes {
                logs.push(*byte);
            }
            for byte in bytes {
                assert_eq!(logs.peek(), Some(byte));
                assert_eq!(
                    logs.peek(),
                    Some(byte),
                    "a failed UART write must retain the byte"
                );
                logs.pop();
            }
            assert!(logs.is_empty());
            assert_eq!(logs.peek(), None);
        }
    }

    #[test]
    fn overflowing_log_suffix_is_dropped_with_one_visible_marker() {
        let mut logs = Logs::new();
        for index in 0..CAPACITY + 100 {
            logs.push(if index % 64 == 63 { b'\n' } else { b'x' });
        }
        for index in 0..CAPACITY {
            assert_eq!(
                logs.peek(),
                Some(if index % 64 == 63 { b'\n' } else { b'x' })
            );
            logs.pop();
        }
        assert!(!logs.is_empty(), "overflow marker must remain pending");
        // Appends before the marker is queued must not hide the earlier loss.
        logs.push(b'y');
        for byte in OVERFLOW {
            assert_eq!(logs.peek(), Some(*byte));
            logs.pop();
        }
        assert!(logs.is_empty());
        logs.push(b'z');
        logs.push(b'\n');
        assert_eq!(logs.peek(), Some(b'z'));
        logs.pop();
        assert_eq!(logs.peek(), Some(b'\n'));
        logs.pop();
        assert!(logs.is_empty());
    }

    #[test]
    fn bounds_newline_free_logs_and_delimits_incomplete_fragments() {
        let mut logs = Logs::new();
        for _ in 0..MAX_LINE * 8 {
            logs.push(b'x');
        }
        let mut output = Vec::new();
        while let Some(byte) = logs.peek() {
            output.push(byte);
            logs.pop();
        }
        let mut expected = vec![b'x'; MAX_LINE];
        expected.extend_from_slice(LONG_LINE);
        assert_eq!(output, expected);
        assert!(logs.is_empty());
        logs.push(b'y'); // Still the discarded suffix of the overlong line.
        assert_eq!(logs.peek(), None);
        logs.push(b'\n');
        logs.push(b'z');
        assert_eq!(logs.peek(), Some(b'z'));
        logs.pop();
        for byte in PARTIAL_LINE {
            assert_eq!(logs.peek(), Some(*byte));
            logs.pop();
        }
        assert!(logs.is_empty());
    }
}
