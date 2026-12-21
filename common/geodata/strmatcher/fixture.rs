use serde::Deserialize;
#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct Rule {
    pub kind: u8,
    pub pattern: String,
    pub value: u32,
}
#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct Row {
    pub input: String,
    pub linear_index: Option<Vec<u32>>,
    pub linear_values: Option<Vec<u32>>,
    pub linear_index_any: bool,
    pub linear_value_any: bool,
    pub linear_any: bool,
    pub index: Option<Vec<u32>>,
    pub values: Option<Vec<u32>>,
    #[serde(rename = "AC")]
    pub ac: Option<Vec<u32>>,
    pub index_any: bool,
    pub value_any: bool,
    #[serde(rename = "ACAny")]
    pub ac_any: bool,
}
#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct Fixture {
    pub rules: Vec<Rule>,
    pub rows: Vec<Row>,
}
