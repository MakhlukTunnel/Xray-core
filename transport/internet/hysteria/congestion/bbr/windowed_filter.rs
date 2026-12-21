//! Port of Go `congestion/bbr/windowed_filter.go`: Kathleen
//! Nichols' windowed min/max filter over a round-trip window.

use std::cmp::Ordering;

#[derive(Debug, Clone, Copy, Default)]
struct Entry<V, T> {
    sample: V,
    time: T,
}

#[derive(Debug, Clone)]
pub struct WindowedFilter<V, T> {
    window_length: T,
    estimates: [Entry<V, T>; 3],
    max: bool,
}

impl<V, T> WindowedFilter<V, T>
where
    V: Copy + Default + PartialEq,
    T: Copy + Default + PartialOrd + std::ops::Sub<Output = T> + std::ops::Div<Output = T>,
    u64: Into<T>,
{
    pub fn new_max(window_length: T) -> Self {
        Self {
            window_length,
            estimates: [Entry::default(); 3],
            max: true,
        }
    }

    pub fn new_min(window_length: T) -> Self {
        Self {
            window_length,
            estimates: [Entry::default(); 3],
            max: false,
        }
    }

    fn compare(&self, a: V, b: V) -> Ordering
    where
        V: PartialOrd,
    {
        let ord = a.partial_cmp(&b).unwrap_or(Ordering::Equal);
        if self.max { ord } else { ord.reverse() }
    }

    pub fn set_window_length(&mut self, window_length: T) {
        self.window_length = window_length;
    }

    pub fn get_best(&self) -> V {
        self.estimates[0].sample
    }

    pub fn get_second_best(&self) -> V {
        self.estimates[1].sample
    }

    pub fn get_third_best(&self) -> V {
        self.estimates[2].sample
    }

    pub fn update(&mut self, new_sample: V, new_time: T)
    where
        V: PartialOrd,
    {
        if self.compare(self.estimates[0].sample, V::default()) == Ordering::Equal
            || self.compare(new_sample, self.estimates[0].sample) != Ordering::Less
            || new_time - self.estimates[2].time > self.window_length
        {
            self.reset(new_sample, new_time);
            return;
        }
        if self.compare(new_sample, self.estimates[1].sample) != Ordering::Less {
            self.estimates[1] = Entry {
                sample: new_sample,
                time: new_time,
            };
            self.estimates[2] = self.estimates[1];
        } else if self.compare(new_sample, self.estimates[2].sample) != Ordering::Less {
            self.estimates[2] = Entry {
                sample: new_sample,
                time: new_time,
            };
        }
        if new_time - self.estimates[0].time > self.window_length {
            self.estimates[0] = self.estimates[1];
            self.estimates[1] = self.estimates[2];
            self.estimates[2] = Entry {
                sample: new_sample,
                time: new_time,
            };
            if new_time - self.estimates[0].time > self.window_length {
                self.estimates[0] = self.estimates[1];
                self.estimates[1] = self.estimates[2];
            }
            return;
        }
        if self.compare(self.estimates[1].sample, self.estimates[0].sample) == Ordering::Equal
            && new_time - self.estimates[1].time > self.window_length / 4u64.into()
        {
            self.estimates[1] = Entry {
                sample: new_sample,
                time: new_time,
            };
            self.estimates[2] = self.estimates[1];
            return;
        }
        if self.compare(self.estimates[2].sample, self.estimates[1].sample) == Ordering::Equal
            && new_time - self.estimates[2].time > self.window_length / 2u64.into()
        {
            self.estimates[2] = Entry {
                sample: new_sample,
                time: new_time,
            };
        }
    }

    pub fn reset(&mut self, new_sample: V, new_time: T) {
        self.estimates[2] = Entry {
            sample: new_sample,
            time: new_time,
        };
        self.estimates[1] = self.estimates[2];
        self.estimates[0] = self.estimates[1];
    }

    pub fn clear(&mut self) {
        self.estimates = [Entry::default(); 3];
    }
}
