use crate::common::errors::Result;
use serde_json::Value;

pub fn parse_json_value(s: &str) -> Result<Value> {
    serde_json::from_str(s).map_err(|e| crate::common::errors::Error::Config(e.to_string()))
}

// Byte-for-byte transitions from infra/conf/json.Reader, including its
// persistent StateSlash behavior after a slash that does not start a comment.
pub fn filter_comments(data: &[u8]) -> Vec<u8> {
    enum State {
        Content,
        Escape,
        Quote(u8),
        QuoteEscape(u8),
        Comment,
        Slash,
        Multi,
        Star,
    }
    let mut state = State::Content;
    let mut out = Vec::with_capacity(data.len());
    for &byte in data {
        state = match state {
            State::Content => match byte {
                b'"' | b'\'' => {
                    out.push(byte);
                    State::Quote(byte)
                }
                b'\\' => State::Escape,
                b'#' => State::Comment,
                b'/' => State::Slash,
                _ => {
                    out.push(byte);
                    State::Content
                }
            },
            State::Escape => {
                out.extend_from_slice(&[b'\\', byte]);
                State::Content
            }
            State::Quote(quote) => match byte {
                b'\\' => State::QuoteEscape(quote),
                byte if byte == quote => {
                    out.push(byte);
                    State::Content
                }
                _ => {
                    out.push(byte);
                    State::Quote(quote)
                }
            },
            State::QuoteEscape(quote) => {
                out.extend_from_slice(&[b'\\', byte]);
                State::Quote(quote)
            }
            State::Comment => {
                if byte == b'\n' {
                    out.push(byte);
                    State::Content
                } else {
                    State::Comment
                }
            }
            State::Slash => match byte {
                b'/' => State::Comment,
                b'*' => State::Multi,
                _ => {
                    out.extend_from_slice(&[b'/', byte]);
                    State::Slash
                }
            },
            State::Multi => match byte {
                b'*' => State::Star,
                b'\n' => {
                    out.push(byte);
                    State::Multi
                }
                _ => State::Multi,
            },
            State::Star => match byte {
                b'/' => State::Content,
                b'*' => State::Star,
                b'\n' => {
                    out.push(byte);
                    State::Star
                }
                _ => State::Multi,
            },
        };
    }
    out
}

/// Borrowed when the input cannot contain comments/escapes that
/// the filter would rewrite (no `#`, `/` or `\\` anywhere).
pub fn filter_comments_cow(data: &[u8]) -> std::borrow::Cow<'_, [u8]> {
    if data.iter().any(|b| matches!(b, b'#' | b'/' | b'\\')) {
        std::borrow::Cow::Owned(filter_comments(data))
    } else {
        std::borrow::Cow::Borrowed(data)
    }
}
