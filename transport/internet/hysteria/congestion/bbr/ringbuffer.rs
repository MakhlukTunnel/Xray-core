//! Port of Go `congestion/bbr/ringbuffer.go`.

#[derive(Debug, Clone)]
pub struct RingBuffer<T> {
    ring: Vec<Option<T>>,
    head_pos: usize,
    tail_pos: usize,
    full: bool,
}

impl<T> Default for RingBuffer<T> {
    fn default() -> Self {
        Self {
            ring: Vec::new(),
            head_pos: 0,
            tail_pos: 0,
            full: false,
        }
    }
}

impl<T> RingBuffer<T> {
    pub fn new(capacity: usize) -> Self {
        let mut rb = Self::default();
        rb.init(capacity);
        rb
    }

    pub fn init(&mut self, size: usize) {
        self.ring = (0..size).map(|_| None).collect();
        self.head_pos = 0;
        self.tail_pos = 0;
        self.full = false;
    }

    pub fn len(&self) -> usize {
        if self.full {
            return self.ring.len();
        }
        if self.tail_pos >= self.head_pos {
            self.tail_pos - self.head_pos
        } else {
            self.tail_pos + self.ring.len() - self.head_pos
        }
    }

    pub fn is_empty(&self) -> bool {
        !self.full && self.head_pos == self.tail_pos
    }

    pub fn push_back(&mut self, t: T) {
        if self.full || self.ring.is_empty() {
            self.grow();
        }
        self.ring[self.tail_pos] = Some(t);
        self.tail_pos += 1;
        if self.tail_pos == self.ring.len() {
            self.tail_pos = 0;
        }
        if self.tail_pos == self.head_pos {
            self.full = true;
        }
    }

    pub fn pop_front(&mut self) -> T {
        assert!(!self.is_empty(), "pop from an empty queue");
        self.full = false;
        let t = self.ring[self.head_pos].take().expect("ring entry");
        self.head_pos += 1;
        if self.head_pos == self.ring.len() {
            self.head_pos = 0;
        }
        t
    }

    pub fn offset(&self, index: usize) -> &T {
        assert!(
            !self.is_empty() && index < self.len(),
            "offset from invalid index"
        );
        let pos = (self.head_pos + index) % self.ring.len();
        self.ring[pos].as_ref().expect("ring entry")
    }

    pub fn offset_mut(&mut self, index: usize) -> &mut T {
        assert!(
            !self.is_empty() && index < self.len(),
            "offset from invalid index"
        );
        let pos = (self.head_pos + index) % self.ring.len();
        self.ring[pos].as_mut().expect("ring entry")
    }

    pub fn front(&self) -> &T {
        self.offset(0)
    }

    pub fn front_mut(&mut self) -> &mut T {
        self.offset_mut(0)
    }

    pub fn back(&self) -> &T {
        self.offset(self.len() - 1)
    }

    fn grow(&mut self) {
        let old_len = self.ring.len();
        let new_size = if old_len == 0 { 1 } else { old_len * 2 };
        let mut new_ring: Vec<Option<T>> = (0..new_size).map(|_| None).collect();
        for i in 0..old_len {
            let pos = (self.head_pos + i) % old_len.max(1);
            if old_len > 0 {
                new_ring[i] = self.ring[pos].take();
            }
        }
        self.ring = new_ring;
        self.head_pos = 0;
        self.tail_pos = old_len;
        self.full = false;
    }

    pub fn clear(&mut self) {
        for slot in &mut self.ring {
            *slot = None;
        }
        self.head_pos = 0;
        self.tail_pos = 0;
        self.full = false;
    }
}
