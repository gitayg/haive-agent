use std::io::Read;
use std::io::Result as IoResult;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::channel;
use std::sync::mpsc::{Receiver, Sender};
use std::sync::Arc;

/// IT-AI patch: the most of an unread body that `drop` reads and discards to keep
/// the connection usable. Past it the connection is poisoned and closed instead.
pub const DRAIN_LIMIT: usize = 1024 * 1024;

/// A `Reader` that reads exactly the number of bytes from a sub-reader.
///
/// If the limit is reached, it returns EOF. If the limit is not reached
/// when the destructor is called, the remaining bytes will be read and
/// thrown away.
pub struct EqualReader<R>
where
    R: Read,
{
    reader: R,
    size: usize,
    last_read_signal: Sender<IoResult<()>>,
    poison: Option<Arc<AtomicBool>>,
}

impl<R> EqualReader<R>
where
    R: Read,
{
    pub fn new(reader: R, size: usize) -> (EqualReader<R>, Receiver<IoResult<()>>) {
        let (tx, rx) = channel();

        let r = EqualReader {
            reader,
            size,
            last_read_signal: tx,
            poison: None,
        };

        (r, rx)
    }

    /// IT-AI patch: `poison` is set when `drop` gives up on an unread body, so the
    /// connection is closed rather than parsing the rest of the body as a request.
    pub fn with_poison(reader: R, size: usize, poison: Arc<AtomicBool>) -> (EqualReader<R>, Receiver<IoResult<()>>) {
        let (mut r, rx) = EqualReader::new(reader, size);
        r.poison = Some(poison);
        (r, rx)
    }
}

impl<R> Read for EqualReader<R>
where
    R: Read,
{
    fn read(&mut self, buf: &mut [u8]) -> IoResult<usize> {
        if self.size == 0 {
            return Ok(0);
        }

        let buf = if buf.len() < self.size {
            buf
        } else {
            &mut buf[..self.size]
        };

        match self.reader.read(buf) {
            Ok(len) => {
                self.size -= len;
                Ok(len)
            }
            err @ Err(_) => err,
        }
    }
}

impl<R> Drop for EqualReader<R>
where
    R: Read,
{
    // IT-AI patch: upstream allocated `vec![0; remaining]` here, so one request
    // claiming a huge Content-Length aborted the process ("memory allocation of N
    // bytes failed"). Drain through a fixed buffer, and only up to DRAIN_LIMIT.
    fn drop(&mut self) {
        let mut drained = 0;
        let mut buf = [0u8; 64 * 1024];

        while self.size > 0 {
            if drained >= DRAIN_LIMIT {
                if let Some(p) = &self.poison {
                    p.store(true, Ordering::SeqCst);
                }
                self.last_read_signal.send(Ok(())).ok();
                return;
            }
            let n = self.size.min(buf.len()).min(DRAIN_LIMIT - drained);

            match self.reader.read(&mut buf[..n]) {
                Err(e) => {
                    self.last_read_signal.send(Err(e)).ok();
                    break;
                }
                Ok(0) => {
                    self.last_read_signal.send(Ok(())).ok();
                    break;
                }
                Ok(other) => {
                    self.size -= other;
                    drained += other;
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::EqualReader;
    use std::io::Read;

    #[test]
    fn test_limit() {
        use std::io::Cursor;

        let mut org_reader = Cursor::new("hello world".to_string().into_bytes());

        {
            let (mut equal_reader, _) = EqualReader::new(org_reader.by_ref(), 5);

            let mut string = String::new();
            equal_reader.read_to_string(&mut string).unwrap();
            assert_eq!(string, "hello");
        }

        let mut string = String::new();
        org_reader.read_to_string(&mut string).unwrap();
        assert_eq!(string, " world");
    }

    #[test]
    fn test_not_enough() {
        use std::io::Cursor;

        let mut org_reader = Cursor::new("hello world".to_string().into_bytes());

        {
            let (mut equal_reader, _) = EqualReader::new(org_reader.by_ref(), 5);

            let mut vec = [0];
            equal_reader.read_exact(&mut vec).unwrap();
            assert_eq!(vec[0], b'h');
        }

        let mut string = String::new();
        org_reader.read_to_string(&mut string).unwrap();
        assert_eq!(string, " world");
    }

    #[test]
    fn a_huge_declared_size_drains_without_allocating_it() {
        use std::io::Cursor;
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::sync::Arc;

        let poison = Arc::new(AtomicBool::new(false));
        let mut org_reader = Cursor::new(vec![b'x'; 10]);
        {
            let _ = EqualReader::with_poison(org_reader.by_ref(), usize::MAX / 2, poison.clone());
        }
        assert_eq!(org_reader.position(), 10);
        assert!(!poison.load(Ordering::SeqCst), "the body ended before the limit");
    }

    #[test]
    fn a_body_past_the_drain_limit_poisons_the_connection() {
        use super::DRAIN_LIMIT;
        use std::io::Cursor;
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::sync::Arc;

        let poison = Arc::new(AtomicBool::new(false));
        let mut org_reader = Cursor::new(vec![b'x'; DRAIN_LIMIT * 3]);
        {
            let _ = EqualReader::with_poison(org_reader.by_ref(), DRAIN_LIMIT * 3, poison.clone());
        }
        assert!(poison.load(Ordering::SeqCst));
        assert!(org_reader.position() < (DRAIN_LIMIT * 2) as u64);
    }
}
