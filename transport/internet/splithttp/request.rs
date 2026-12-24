use super::{
    common::*,
    config::SplitHttpConfig,
    http::{Body, error},
    xpadding::{generate_padding, huffman_length},
};
use crate::common::base64::Engine;
use crate::common::errors::Result;
use http::{HeaderMap, HeaderName, HeaderValue, Request, Response, StatusCode};
use std::collections::HashMap;

fn set(headers: &mut HeaderMap, key: &str, value: &str) -> Result<()> {
    headers.insert(
        HeaderName::from_bytes(key.as_bytes()).map_err(error)?,
        HeaderValue::from_str(value).map_err(error)?,
    );
    Ok(())
}
fn cookie(headers: &mut HeaderMap, key: &str, value: &str) -> Result<()> {
    let old = headers
        .get("cookie")
        .and_then(|h| h.to_str().ok())
        .unwrap_or("");
    let value = if old.is_empty() {
        format!("{key}={value}")
    } else {
        format!("{old}; {key}={value}")
    };
    set(headers, "cookie", &value)
}
fn add_query(url: &mut crate::common::url::Url, key: &str, value: &str) {
    let mut pairs: std::collections::BTreeMap<String, String> =
        url.query_pairs().into_iter().collect();
    pairs.insert(key.into(), value.into());
    url.set_query_pairs(pairs.iter().map(|(k, v)| (k.as_str(), v.as_str())));
}
pub(super) fn build(
    cfg: &SplitHttpConfig,
    raw_url: &str,
    session: &str,
    seq: &str,
    payload: Option<&[u8]>,
    streaming: bool,
    body: Body,
) -> Result<Request<Body>> {
    let mut url = crate::common::url::Url::parse(raw_url).map_err(error)?;
    let mut headers = HeaderMap::new();
    for (key, value) in &cfg.headers {
        set(&mut headers, key, value)?;
    }
    set(&mut headers, "accept-encoding", "identity")?;
    let mut body = body;
    if let Some(payload) = payload {
        match cfg.get_normalized_uplink_data_placement() {
            PLACEMENT_HEADER | PLACEMENT_COOKIE => {
                let encoded =
                    crate::common::base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(payload);
                let mut at = 0;
                let mut i = 0;
                while at < encoded.len() {
                    let size = (cfg.chunk_range().rand() as usize).min(encoded.len() - at);
                    if cfg.get_normalized_uplink_data_placement() == PLACEMENT_HEADER {
                        set(
                            &mut headers,
                            &format!("{}-{i}", cfg.payload_key()),
                            &encoded[at..at + size],
                        )?;
                    } else {
                        cookie(
                            &mut headers,
                            &format!("{}_{i}", cfg.payload_key()),
                            &encoded[at..at + size],
                        )?;
                    }
                    at += size;
                    i += 1;
                }
                body = super::http::empty();
            }
            _ => {
                set(&mut headers, "content-length", &payload.len().to_string())?;
            }
        }
    }
    let padding = generate_padding(&cfg.x_padding_method, cfg.padding_range().rand() as usize);
    let (placement, key, header) = if cfg.x_padding_obfs_mode {
        (
            if cfg.x_padding_placement.is_empty() {
                PLACEMENT_QUERY_IN_HEADER
            } else {
                &cfg.x_padding_placement
            },
            if cfg.x_padding_key.is_empty() {
                "x_padding"
            } else {
                &cfg.x_padding_key
            },
            if cfg.x_padding_header.is_empty() {
                "X-Padding"
            } else {
                &cfg.x_padding_header
            },
        )
    } else {
        (PLACEMENT_QUERY_IN_HEADER, "x_padding", "Referer")
    };
    match placement {
        PLACEMENT_HEADER => set(&mut headers, header, &padding)?,
        PLACEMENT_COOKIE => cookie(&mut headers, key, &padding)?,
        PLACEMENT_QUERY => add_query(&mut url, key, &padding),
        _ => {
            let mut referer = url.clone();
            referer.set_query(Some(&format!("{key}={padding}")));
            set(&mut headers, header, &referer.as_str())?;
        }
    }
    for (value, placement, key) in [
        (
            session,
            cfg.get_normalized_session_placement(),
            cfg.get_normalized_session_key(),
        ),
        (
            seq,
            cfg.get_normalized_seq_placement(),
            cfg.get_normalized_seq_key(),
        ),
    ] {
        if value.is_empty() {
            continue;
        }
        match placement {
            PLACEMENT_PATH => url.set_path(&SplitHttpConfig::append_to_path(url.path(), value)),
            PLACEMENT_QUERY => add_query(&mut url, key, value),
            PLACEMENT_HEADER => set(&mut headers, key, value)?,
            PLACEMENT_COOKIE => cookie(&mut headers, key, value)?,
            _ => {}
        }
    }
    if streaming && !cfg.no_grpc_header {
        set(&mut headers, "content-type", "application/grpc")?;
    }
    let method = if streaming || payload.is_some() {
        cfg.get_normalized_uplink_http_method()
    } else {
        "GET"
    };
    let mut request = Request::builder()
        .method(method)
        .uri(url.as_str())
        .body(body)
        .map_err(error)?;
    *request.headers_mut() = headers;
    Ok(request)
}
pub(super) fn maps(
    headers: &HeaderMap,
    uri: &http::Uri,
) -> (
    HashMap<String, String>,
    HashMap<String, String>,
    HashMap<String, String>,
) {
    let mut head = HashMap::new();
    for (key, value) in headers {
        head.entry(key.to_string())
            .or_insert_with(|| value.to_str().unwrap_or("").to_string());
    }
    let query = crate::common::url::form_urlencoded_parse(uri.query().unwrap_or(""))
        .into_iter()
        .fold(HashMap::new(), |mut map, (key, value)| {
            map.entry(key).or_insert(value);
            map
        });
    let mut cookies = HashMap::new();
    for raw in headers.get_all("cookie") {
        for item in raw.to_str().unwrap_or("").split(';') {
            if let Some((key, value)) = item.trim().split_once('=') {
                cookies
                    .entry(key.into())
                    .or_insert(value.trim_matches('"').into());
            }
        }
    }
    (head, query, cookies)
}
/// Go `ExtractXPaddingFromRequest`: padding value and its placement
/// description (used by the hub's invalid-padding log line).
pub(super) fn extract_padding(
    cfg: &SplitHttpConfig,
    headers: &HeaderMap,
    query: &HashMap<String, String>,
    cookies: &HashMap<String, String>,
) -> (String, String) {
    let header = |name: &str| {
        headers
            .get(name)
            .and_then(|h| h.to_str().ok())
            .unwrap_or("")
    };
    let from_url = |raw: &str, key: &str| {
        crate::common::url::Url::parse(raw)
            .ok()
            .and_then(|u| {
                u.query_pairs()
                    .into_iter()
                    .find(|(k, _)| k == key)
                    .map(|(_, v)| v)
            })
            .unwrap_or_default()
    };
    if !cfg.x_padding_obfs_mode {
        return if header("referer").is_empty() {
            (
                query.get("x_padding").cloned().unwrap_or_default(),
                format!("{PLACEMENT_QUERY}, key=x_padding"),
            )
        } else {
            (
                from_url(header("referer"), "x_padding"),
                format!("{PLACEMENT_QUERY_IN_HEADER}=Referer, key=x_padding"),
            )
        };
    }
    let key = if cfg.x_padding_key.is_empty() {
        "x_padding"
    } else {
        &cfg.x_padding_key
    };
    let header_name = if cfg.x_padding_header.is_empty() {
        "X-Padding"
    } else {
        &cfg.x_padding_header
    };
    let h = header(header_name);
    if let Some(value) = cookies.get(key).filter(|v| !v.is_empty()) {
        (value.clone(), format!("{PLACEMENT_COOKIE}, key={key}"))
    } else if !h.is_empty() {
        if cfg.x_padding_placement == PLACEMENT_HEADER {
            (h.into(), format!("{PLACEMENT_HEADER}={header_name}"))
        } else {
            (
                from_url(h, key),
                format!("{PLACEMENT_QUERY_IN_HEADER}={header_name}, key={key}"),
            )
        }
    } else {
        let value = query.get(key).cloned().unwrap_or_default();
        let placement = if value.is_empty() {
            String::new()
        } else {
            format!("{PLACEMENT_QUERY}, key={key}")
        };
        (value, placement)
    }
}
pub(super) fn valid_padding(
    cfg: &SplitHttpConfig,
    headers: &HeaderMap,
    query: &HashMap<String, String>,
    cookies: &HashMap<String, String>,
) -> bool {
    let (value, _) = extract_padding(cfg, headers, query, cookies);
    let range = cfg.padding_range();
    let tolerance = if cfg.x_padding_method == "tokenish" {
        2
    } else {
        0
    };
    let length = if tolerance > 0 {
        huffman_length(value.as_bytes())
    } else {
        value.len()
    } as i32;
    !value.is_empty() && length >= range.from - tolerance && length <= range.to + tolerance
}
pub(super) fn response(
    cfg: &SplitHttpConfig,
    status: StatusCode,
    body: Body,
    request_headers: &HeaderMap,
    stream: bool,
) -> Result<Response<Body>> {
    let mut response = Response::builder()
        .status(status)
        .body(body)
        .map_err(error)?;
    let head = response.headers_mut();
    set(
        head,
        "access-control-allow-origin",
        request_headers
            .get("origin")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("*"),
    )?;
    let padding = generate_padding(&cfg.x_padding_method, cfg.padding_range().rand() as usize);
    if !cfg.x_padding_obfs_mode {
        set(head, "X-Padding", &padding)?;
    } else {
        let key = if cfg.x_padding_key.is_empty() {
            "x_padding"
        } else {
            &cfg.x_padding_key
        };
        match cfg.x_padding_placement.as_str() {
            "cookie" => set(head, "set-cookie", &format!("{key}={padding}; Path=/"))?,
            "header" => set(
                head,
                if cfg.x_padding_header.is_empty() {
                    "X-Padding"
                } else {
                    &cfg.x_padding_header
                },
                &padding,
            )?,
            "" | "queryInHeader" => set(
                head,
                if cfg.x_padding_header.is_empty() {
                    "X-Padding"
                } else {
                    &cfg.x_padding_header
                },
                &format!("?{key}={padding}"),
            )?,
            _ => {}
        }
    }
    if [
        cfg.get_normalized_session_placement(),
        cfg.get_normalized_seq_placement(),
        cfg.get_normalized_uplink_data_placement(),
        cfg.x_padding_placement.as_str(),
    ]
    .contains(&PLACEMENT_COOKIE)
    {
        set(head, "access-control-allow-credentials", "true")?;
    }
    if stream {
        set(head, "x-accel-buffering", "no")?;
        set(head, "cache-control", "no-store")?;
        if !cfg.no_sse_header {
            set(head, "content-type", "text/event-stream")?;
        }
    }
    Ok(response)
}
