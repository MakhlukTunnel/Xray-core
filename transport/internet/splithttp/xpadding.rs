use rand::Rng;

pub const PADDING_METHOD_REPEAT_X: &str = "repeat-x";
pub const PADDING_METHOD_TOKENISH: &str = "tokenish";

pub const CHARSET_BASE62: &[u8] = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";

pub fn rand_string_base62(n: usize) -> String {
    if n == 0 {
        return String::new();
    }
    let mut rng = rand::thread_rng();
    let mut s = String::with_capacity(n);
    for _ in 0..n {
        let idx = rng.gen_range(0..CHARSET_BASE62.len());
        s.push(CHARSET_BASE62[idx] as char);
    }
    s
}

pub fn generate_tokenish_padding(target_bytes: usize) -> String {
    if target_bytes == 0 {
        return String::new();
    }
    let mut value = rand_string_base62((target_bytes * 5).div_ceil(4));
    let mut adjust = b'X';
    for _ in 0..150 {
        let length = huffman_length(value.as_bytes());
        if length.abs_diff(target_bytes) <= 2 {
            break;
        }
        if length < target_bytes {
            value.push(adjust as char);
            adjust = if adjust == b'X' { b'Z' } else { b'X' };
        } else if value.len() > 1 {
            value.pop();
        } else {
            break;
        }
    }
    value
}

pub fn generate_repeat_x(target_bytes: usize) -> String {
    if target_bytes == 0 {
        return String::new();
    }
    "X".repeat(target_bytes)
}

pub fn generate_padding(method: &str, length: usize) -> String {
    match method {
        PADDING_METHOD_REPEAT_X => generate_repeat_x(length),
        PADDING_METHOD_TOKENISH => generate_tokenish_padding(length),
        _ => generate_repeat_x(length),
    }
}

pub fn apply_x_padding(
    headers: &mut Vec<(String, String)>,
    header_key: &str,
    method: &str,
    length: usize,
) {
    if length > 0 {
        let padding = generate_padding(method, length);
        headers.push((header_key.to_string(), padding));
    }
}

pub struct XPadding;

impl XPadding {
    pub fn generate(method: &str, length: usize) -> String {
        generate_padding(method, length)
    }
}

// RFC 7541 Appendix B code lengths (wire constants).
const HUFFMAN_BITS: [u8; 256] = [
    13, 23, 28, 28, 28, 28, 28, 28, 28, 24, 30, 28, 28, 30, 28, 28, 28, 28, 28, 28, 28, 28, 30, 28,
    28, 28, 28, 28, 28, 28, 28, 28, 6, 10, 10, 12, 13, 6, 8, 11, 10, 10, 8, 11, 8, 6, 6, 6, 5, 5,
    5, 6, 6, 6, 6, 6, 6, 6, 7, 8, 15, 6, 12, 10, 13, 6, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7,
    7, 7, 7, 7, 7, 7, 7, 7, 8, 7, 8, 13, 19, 13, 14, 6, 15, 5, 6, 5, 6, 5, 6, 6, 6, 5, 7, 7, 6, 6,
    6, 5, 6, 7, 6, 5, 5, 6, 7, 7, 7, 7, 7, 15, 11, 14, 13, 28, 20, 22, 20, 20, 22, 22, 22, 23, 22,
    23, 23, 23, 23, 23, 24, 23, 24, 24, 22, 23, 24, 23, 23, 23, 23, 21, 22, 23, 22, 23, 23, 24, 22,
    21, 20, 22, 22, 23, 23, 21, 23, 22, 22, 24, 21, 22, 23, 23, 21, 21, 22, 21, 23, 22, 23, 23, 20,
    22, 22, 22, 23, 22, 22, 23, 26, 26, 20, 19, 22, 23, 22, 25, 26, 26, 26, 27, 27, 26, 24, 25, 19,
    21, 26, 27, 27, 26, 27, 24, 21, 21, 26, 26, 28, 27, 27, 27, 20, 24, 20, 21, 22, 21, 21, 23, 22,
    22, 25, 25, 24, 24, 26, 23, 26, 27, 26, 26, 27, 27, 27, 27, 27, 28, 27, 27, 27, 27, 27, 26,
];
pub fn huffman_length(value: &[u8]) -> usize {
    value
        .iter()
        .map(|b| HUFFMAN_BITS[*b as usize] as usize)
        .sum::<usize>()
        .div_ceil(8)
}
