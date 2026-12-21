use serde_json::{Map, Value, json};
use std::sync::OnceLock;

pub(super) fn schema() -> &'static Value {
    static SCHEMA: OnceLock<Value> = OnceLock::new();
    SCHEMA.get_or_init(|| serde_json::from_str(include_str!("schema.json")).unwrap())
}

pub(super) fn varint(data: &mut &[u8]) -> Result<u64, String> {
    let mut result = 0u64;
    for shift in (0..70).step_by(7) {
        let byte = *data.first().ok_or("truncated protobuf varint")?;
        *data = &data[1..];
        if shift == 63 && byte > 1 {
            return Err("invalid protobuf varint".into());
        }
        result |= u64::from(byte & 127) << shift;
        if byte < 128 {
            return Ok(result);
        }
    }
    Err("invalid protobuf varint".into())
}

fn take<'a>(data: &mut &'a [u8], count: usize) -> Result<&'a [u8], String> {
    if data.len() < count {
        return Err("truncated protobuf field".into());
    }
    let (part, rest) = data.split_at(count);
    *data = rest;
    Ok(part)
}

fn wire(data: &mut &[u8], kind: u64) -> Result<Value, String> {
    Ok(match kind {
        0 => json!(varint(data)?),
        1 => json!(u64::from_le_bytes(take(data, 8)?.try_into().unwrap())),
        2 => {
            let size = varint(data)? as usize;
            json!(take(data, size)?)
        }
        5 => json!(u32::from_le_bytes(take(data, 4)?.try_into().unwrap())),
        _ => return Err("unsupported protobuf wire type".into()),
    })
}

fn bytes(value: &Value) -> Vec<u8> {
    value
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_u64().unwrap() as u8)
        .collect()
}

pub(super) fn decode(name: &str, data: &[u8]) -> Result<Value, String> {
    decode_depth(name, data, 0)
}

fn decode_depth(name: &str, mut data: &[u8], depth: usize) -> Result<Value, String> {
    if depth > 100 {
        return Err("protobuf recursion limit exceeded".into());
    }
    let descriptor = &schema()["messages"][name];
    let fields = descriptor["fields"]
        .as_array()
        .ok_or_else(|| format!("unknown protobuf type {name}"))?;
    let mut result = Map::new();
    while !data.is_empty() {
        let tag = varint(&mut data)?;
        if tag >> 3 == 0 {
            return Err("invalid protobuf field number".into());
        }
        let value = wire(&mut data, tag & 7)?;
        let Some(field) = fields
            .iter()
            .find(|field| field["number"].as_u64() == Some(tag >> 3))
        else {
            continue;
        };
        let kind = field["kind"].as_u64().unwrap();
        let type_name = field["type"].as_str().unwrap();
        let field_name = field["name"].as_str().unwrap();
        let repeated = field["repeated"].as_bool().unwrap();
        let packed = repeated && tag & 7 == 2 && ![9, 11, 12].contains(&kind);
        let expected_wire = match kind {
            1 | 6 | 16 => 1,
            2 | 7 | 15 => 5,
            9 | 11 | 12 => 2,
            _ => 0,
        };
        if !packed && tag & 7 != expected_wire {
            return Err(format!("wrong protobuf wire type for {name}.{field_name}"));
        }
        let raw_values = if packed {
            let encoded = bytes(&value);
            let mut packed = encoded.as_slice();
            let mut values = Vec::new();
            while !packed.is_empty() {
                values.push(wire(
                    &mut packed,
                    match kind {
                        1 | 6 | 16 => 1,
                        2 | 7 | 15 => 5,
                        _ => 0,
                    },
                )?);
            }
            values
        } else {
            vec![value]
        };
        for raw in raw_values {
            if !repeated
                && kind != 11
                && (is_zero(&raw) || raw.as_array().is_some_and(Vec::is_empty))
            {
                result.remove(field_name);
                continue;
            }
            let value = match kind {
                9 => Value::String(
                    String::from_utf8(bytes(&raw)).map_err(|_| "invalid protobuf UTF-8")?,
                ),
                11 => decode_depth(type_name, &bytes(&raw), depth + 1)?,
                12 => raw,
                8 => json!(raw.as_u64().unwrap() != 0),
                14 => {
                    let number = (raw.as_u64().unwrap() as i32).to_string();
                    schema()["enums"][type_name][&number]
                        .as_str()
                        .map_or_else(|| json!(raw.as_u64().unwrap() as i32), |name| json!(name))
                }
                3 | 16 => json!(raw.as_u64().unwrap() as i64),
                5 | 15 => json!(raw.as_u64().unwrap() as i32),
                17 => {
                    let n = raw.as_u64().unwrap() as u32;
                    json!(((n >> 1) as i32) ^ -((n & 1) as i32))
                }
                18 => {
                    let n = raw.as_u64().unwrap();
                    json!(((n >> 1) as i64) ^ -((n & 1) as i64))
                }
                1 => json!(f64::from_bits(raw.as_u64().unwrap())),
                2 => json!(f32::from_bits(raw.as_u64().unwrap() as u32)),
                _ => raw,
            };
            if repeated && kind == 11 && schema()["messages"][type_name]["map_entry"] == true {
                let entry = result.entry(field_name).or_insert_with(|| json!({}));
                let key = value.get("key").cloned().unwrap_or_else(|| json!(""));
                let key = key
                    .as_str()
                    .map(str::to_owned)
                    .unwrap_or_else(|| key.to_string());
                entry.as_object_mut().unwrap().insert(
                    key,
                    value.get("value").cloned().unwrap_or_else(|| {
                        let kind = schema()["messages"][type_name]["fields"][1]["kind"]
                            .as_u64()
                            .unwrap();
                        match kind {
                            8 => json!(false),
                            9 => json!(""),
                            11 => Value::Null,
                            _ => json!(0),
                        }
                    }),
                );
            } else if repeated {
                result
                    .entry(field_name)
                    .or_insert_with(|| json!([]))
                    .as_array_mut()
                    .unwrap()
                    .push(value);
            } else if kind == 11 {
                match (result.get_mut(field_name), &value) {
                    (Some(Value::Object(existing)), Value::Object(next)) => {
                        existing.extend(next.clone())
                    }
                    _ => {
                        result.insert(field_name.into(), value);
                    }
                }
            } else if !is_zero(&value) {
                result.insert(field_name.into(), value);
            } else {
                result.remove(field_name);
            }
        }
    }
    if name == "xray.common.serial.TypedMessage" {
        let Some(type_name) = result.get("type").and_then(Value::as_str) else {
            return Ok(Value::Null);
        };
        if schema()["messages"][type_name].is_null() {
            return Ok(Value::Null);
        }
        let encoded = result.get("value").map(bytes).unwrap_or_default();
        let mut value = decode_depth(type_name, &encoded, depth + 1)?;
        if let Value::Object(ref mut object) = value {
            object.insert("_TypedMessage_".into(), json!(type_name));
        }
        return Ok(value);
    }
    if name == "xray.common.net.IPOrDomain" {
        if let Some(value) = result.get("domain") {
            return Ok(value.clone());
        }
        if let Some(value) = result.get("ip") {
            let bytes = bytes(value);
            return Ok(match bytes.len() {
                4 => {
                    json!(std::net::Ipv4Addr::from(<[u8; 4]>::try_from(bytes).unwrap()).to_string())
                }
                16 => json!(
                    std::net::Ipv6Addr::from(<[u8; 16]>::try_from(bytes).unwrap()).to_string()
                ),
                _ => Value::Null,
            });
        }
    }
    if name == "xray.common.net.PortList" {
        let ranges = result
            .get("range")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        if ranges.len() == 1 && ranges[0].get("From") == ranges[0].get("To") {
            return Ok(ranges[0].get("From").cloned().unwrap_or(json!(0)));
        }
        return Ok(json!(
            ranges
                .iter()
                .map(|r| {
                    let from = r["From"].as_u64().unwrap_or(0);
                    let to = r["To"].as_u64().unwrap_or(0);
                    if from == to {
                        from.to_string()
                    } else {
                        format!("{from}-{to}")
                    }
                })
                .collect::<Vec<_>>()
                .join(",")
        ));
    }
    Ok(Value::Object(result))
}

fn is_zero(value: &Value) -> bool {
    value.is_null()
        || value.as_bool() == Some(false)
        || value.as_i64() == Some(0)
        || value.as_u64() == Some(0)
        || value.as_str() == Some("")
}

pub(super) fn format(name: &str, data: &[u8]) -> Result<String, String> {
    let value = decode(name, data)?;
    let mut buffer = Vec::new();
    let mut serializer = serde_json::Serializer::with_formatter(
        &mut buffer,
        serde_json::ser::PrettyFormatter::with_indent(b"    "),
    );
    serde::Serialize::serialize(&value, &mut serializer).map_err(|e| e.to_string())?;
    let text = String::from_utf8(buffer)
        .unwrap()
        .replace('\u{2028}', "\\u2028")
        .replace('\u{2029}', "\\u2029");
    // Go's encoder newline plus showJSONResponse's Fprintln newline.
    Ok(format!("{text}\n\n"))
}
