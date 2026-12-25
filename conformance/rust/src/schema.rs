//! Lightweight, zero-dependency JSON Schema Draft 2020-12 evaluator tailored to the
//! four companion DDP schemas (`ddp-common`, `ddp-consumer`, `ddp-provider`, `ddp`).

use std::collections::HashMap;
use std::path::Path;

use serde_json::Value;

use crate::png::base64_decode_strict;
use crate::validate::{is_extension_id, is_open_code};

#[derive(Clone, Debug)]
pub struct SchemaSet {
    docs: HashMap<String, Value>,
}

impl SchemaSet {
    /// Load `ddp-common.schema.json`, `ddp-consumer.schema.json`, `ddp-provider.schema.json`,
    /// and `ddp.schema.json` from `dir`.
    pub fn load_from_dir(dir: &Path) -> Result<Self, String> {
        let mut docs = HashMap::new();
        for name in [
            "ddp-common.schema.json",
            "ddp-consumer.schema.json",
            "ddp-provider.schema.json",
            "ddp.schema.json",
        ] {
            let path = dir.join(name);
            let raw = std::fs::read_to_string(&path)
                .map_err(|e| format!("failed to read {}: {e}", path.display()))?;
            let val: Value = serde_json::from_str(&raw)
                .map_err(|e| format!("invalid JSON in {}: {e}", path.display()))?;
            docs.insert(name.to_string(), val);
        }
        Ok(Self { docs })
    }

    pub fn from_docs(docs: HashMap<String, Value>) -> Self {
        Self { docs }
    }

    /// Validate a JSON instance against a schema file and optional `#/$defs/...` JSON pointer.
    pub fn validate(&self, doc_name: &str, pointer: &str, instance: &Value) -> Result<(), String> {
        let root = self
            .docs
            .get(doc_name)
            .ok_or_else(|| format!("schema document {doc_name:?} not loaded"))?;
        let schema = resolve_pointer(root, pointer)
            .ok_or_else(|| format!("pointer {pointer:?} not found in {doc_name}"))?;
        self.eval(doc_name, schema, instance)
    }

    pub fn validate_consumer_frame(&self, instance: &Value) -> Result<(), String> {
        self.validate("ddp-consumer.schema.json", "", instance)
    }

    pub fn validate_provider_frame(&self, instance: &Value) -> Result<(), String> {
        self.validate("ddp-provider.schema.json", "", instance)
    }

    pub fn validate_endpoint(&self, instance: &Value) -> Result<(), String> {
        self.validate("ddp-common.schema.json", "/$defs/Endpoint", instance)
    }

    fn eval(&self, current_doc: &str, schema: &Value, instance: &Value) -> Result<(), String> {
        let Some(obj) = schema.as_object() else {
            return match schema.as_bool() {
                Some(true) => Ok(()),
                Some(false) => Err("boolean false schema".into()),
                None => Err("schema must be object or bool".into()),
            };
        };

        if let Some(r) = obj.get("$ref").and_then(Value::as_str) {
            let (target_doc, ptr) = split_ref(current_doc, r)?;
            let root = self
                .docs
                .get(target_doc)
                .ok_or_else(|| format!("referenced doc {target_doc:?} not loaded"))?;
            let target = resolve_pointer(root, ptr)
                .ok_or_else(|| format!("unresolved $ref {r:?} in {target_doc}"))?;
            self.eval(target_doc, target, instance)?;
        }

        if let Some(t) = obj.get("type") {
            if !matches_type(t, instance) {
                return Err(format!("type mismatch: expected {t}, got {instance}"));
            }
        }

        if let Some(c) = obj.get("const") {
            if !json_equal(c, instance) {
                return Err(format!("const mismatch: expected {c}, got {instance}"));
            }
        }

        if let Some(en) = obj.get("enum").and_then(Value::as_array) {
            if !en.iter().any(|cand| json_equal(cand, instance)) {
                return Err(format!("enum mismatch: {instance} not in {en:?}"));
            }
        }

        if let Some(n) = instance.as_f64() {
            if let Some(min) = obj.get("minimum").and_then(Value::as_f64) {
                if n < min {
                    return Err(format!("number {n} < minimum {min}"));
                }
            }
            if let Some(max) = obj.get("maximum").and_then(Value::as_f64) {
                if n > max {
                    return Err(format!("number {n} > maximum {max}"));
                }
            }
        }

        if let Some(s) = instance.as_str() {
            let char_len = s.chars().count();
            if let Some(min_l) = obj.get("minLength").and_then(Value::as_u64) {
                if (char_len as u64) < min_l {
                    return Err(format!("string char len {char_len} < minLength {min_l}"));
                }
            }
            if let Some(max_l) = obj.get("maxLength").and_then(Value::as_u64) {
                if (char_len as u64) > max_l {
                    return Err(format!("string char len {char_len} > maxLength {max_l}"));
                }
            }
            if let Some(pat) = obj.get("pattern").and_then(Value::as_str) {
                if !matches_ddp_pattern(pat, s)? {
                    return Err(format!("string {s:?} failed pattern {pat:?}"));
                }
            }
        }

        if let Some(arr) = instance.as_array() {
            if let Some(min_i) = obj.get("minItems").and_then(Value::as_u64) {
                if (arr.len() as u64) < min_i {
                    return Err(format!("array len {} < minItems {min_i}", arr.len()));
                }
            }
            if let Some(max_i) = obj.get("maxItems").and_then(Value::as_u64) {
                if (arr.len() as u64) > max_i {
                    return Err(format!("array len {} > maxItems {max_i}", arr.len()));
                }
            }
            if obj.get("uniqueItems").and_then(Value::as_bool) == Some(true) {
                for i in 0..arr.len() {
                    for j in (i + 1)..arr.len() {
                        if json_equal(&arr[i], &arr[j]) {
                            return Err(format!("array violates uniqueItems at indices {i}, {j}"));
                        }
                    }
                }
            }
            if let Some(item_schema) = obj.get("items") {
                for (i, item) in arr.iter().enumerate() {
                    self.eval(current_doc, item_schema, item)
                        .map_err(|e| format!("array[{i}]: {e}"))?;
                }
            }
            if let Some(contains_schema) = obj.get("contains") {
                if !arr
                    .iter()
                    .any(|item| self.eval(current_doc, contains_schema, item).is_ok())
                {
                    return Err("array failed 'contains' constraint".into());
                }
            }
        }

        if let Some(inst_obj) = instance.as_object() {
            if let Some(req) = obj.get("required").and_then(Value::as_array) {
                for key in req {
                    let k = key.as_str().ok_or("required entry must be string")?;
                    if !inst_obj.contains_key(k) {
                        return Err(format!("missing required property {k:?}"));
                    }
                }
            }
            if let Some(props) = obj.get("properties").and_then(Value::as_object) {
                for (k, prop_schema) in props {
                    if let Some(val) = inst_obj.get(k) {
                        self.eval(current_doc, prop_schema, val)
                            .map_err(|e| format!("property {k:?}: {e}"))?;
                    }
                }
            }
        }

        if let Some(all_of) = obj.get("allOf").and_then(Value::as_array) {
            for sub in all_of {
                self.eval(current_doc, sub, instance)?;
            }
        }

        if let Some(any_of) = obj.get("anyOf").and_then(Value::as_array) {
            if !any_of
                .iter()
                .any(|sub| self.eval(current_doc, sub, instance).is_ok())
            {
                return Err("instance matched none of anyOf branches".into());
            }
        }

        if let Some(one_of) = obj.get("oneOf").and_then(Value::as_array) {
            let matches = one_of
                .iter()
                .filter(|sub| self.eval(current_doc, sub, instance).is_ok())
                .count();
            if matches != 1 {
                return Err(format!("instance matched {matches} of oneOf branches (need 1)"));
            }
        }

        if let Some(not_schema) = obj.get("not") {
            if self.eval(current_doc, not_schema, instance).is_ok() {
                return Err("instance matched forbidden 'not' schema".into());
            }
        }

        if let Some(if_schema) = obj.get("if") {
            let cond = self.eval(current_doc, if_schema, instance).is_ok();
            if cond {
                if let Some(then_schema) = obj.get("then") {
                    self.eval(current_doc, then_schema, instance)?;
                }
            } else if let Some(else_schema) = obj.get("else") {
                self.eval(current_doc, else_schema, instance)?;
            }
        }

        Ok(())
    }
}

fn split_ref<'a>(current_doc: &'a str, ref_str: &'a str) -> Result<(&'a str, &'a str), String> {
    if let Some(ptr) = ref_str.strip_prefix('#') {
        Ok((current_doc, ptr))
    } else if let Some((file, ptr)) = ref_str.split_once('#') {
        Ok((file, ptr))
    } else {
        Ok((ref_str, ""))
    }
}

fn resolve_pointer<'a>(root: &'a Value, ptr: &str) -> Option<&'a Value> {
    if ptr.is_empty() {
        return Some(root);
    }
    let mut cur = root;
    for part in ptr.trim_start_matches('/').split('/') {
        let unescaped = part.replace("~1", "/").replace("~0", "~");
        cur = cur.get(&unescaped)?;
    }
    Some(cur)
}

fn matches_type(type_val: &Value, instance: &Value) -> bool {
    match type_val {
        Value::String(s) => matches_single_type(s, instance),
        Value::Array(arr) => arr
            .iter()
            .filter_map(Value::as_str)
            .any(|s| matches_single_type(s, instance)),
        _ => false,
    }
}

fn matches_single_type(t: &str, v: &Value) -> bool {
    match t {
        "null" => v.is_null(),
        "boolean" => v.is_boolean(),
        "string" => v.is_string(),
        "array" => v.is_array(),
        "object" => v.is_object(),
        "number" => v.is_number(),
        "integer" => {
            v.is_i64()
                || v.is_u64()
                || v.as_f64()
                    .is_some_and(|f| f.is_finite() && f.fract() == 0.0)
        }
        _ => false,
    }
}

/// JSON Schema equality (numbers equal by numeric value, e.g., 1 == 1.0).
fn json_equal(a: &Value, b: &Value) -> bool {
    match (a, b) {
        (Value::Null, Value::Null) => true,
        (Value::Bool(x), Value::Bool(y)) => x == y,
        (Value::String(x), Value::String(y)) => x == y,
        (Value::Number(x), Value::Number(y)) => {
            if let (Some(u1), Some(u2)) = (x.as_u64(), y.as_u64()) {
                u1 == u2
            } else if let (Some(i1), Some(i2)) = (x.as_i64(), y.as_i64()) {
                i1 == i2
            } else if let (Some(f1), Some(f2)) = (x.as_f64(), y.as_f64()) {
                f1 == f2
            } else {
                false
            }
        }
        (Value::Array(x), Value::Array(y)) => {
            x.len() == y.len() && x.iter().zip(y.iter()).all(|(l, r)| json_equal(l, r))
        }
        (Value::Object(x), Value::Object(y)) => {
            x.len() == y.len()
                && x.iter()
                    .all(|(k, v)| y.get(k).is_some_and(|yv| json_equal(v, yv)))
        }
        _ => false,
    }
}

/// Exact deterministic matchers for every regex pattern declared in `ddp-common.schema.json`.
fn matches_ddp_pattern(pattern: &str, s: &str) -> Result<bool, String> {
    match pattern {
        "^[^\u{0000}-\u{001f}\u{007f}]+$" => {
            Ok(!s.is_empty() && !s.bytes().any(|b| b <= 0x1F || b == 0x7F))
        }
        "^[a-z][a-z0-9_]*$" => Ok(is_open_code(s)),
        "^[A-Za-z][A-Za-z0-9_-]*(\\.[A-Za-z][A-Za-z0-9_-]*)+@[1-9][0-9]{0,8}$" => {
            Ok(is_extension_id(s))
        }
        "^/[^\u{0000}-\u{001f}\u{007f}]+$" => Ok(s.starts_with('/')
            && s.len() >= 2
            && !s.bytes().any(|b| b <= 0x1F || b == 0x7F)),
        "^\\\\\\\\\\.\\\\pipe\\\\[^\u{0000}-\u{001f}\u{007f}]+$" => Ok(s
            .starts_with(r"\\.\pipe\")
            && s.len() > r"\\.\pipe\".len()
            && !s.bytes().any(|b| b <= 0x1F || b == 0x7F)),
        "^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$" => {
            // Note: regex permits empty string, while PngBase64 has minLength: 4.
            // Regex also checks charset/padding structure without checking trailing non-zero bits.
            Ok(matches_base64_syntax(s))
        }
        "^[^\u{0000}-\u{0008}\u{000b}\u{000c}\u{000e}-\u{001f}\u{007f}]*$" => Ok(!s
            .bytes()
            .any(|b| (b <= 0x1F && b != b'\t' && b != b'\n' && b != b'\r') || b == 0x7F)),
        other => Err(format!("unrecognized regex pattern in schema: {other:?}")),
    }
}

fn matches_base64_syntax(s: &str) -> bool {
    let b = s.as_bytes();
    if b.is_empty() {
        return true;
    }
    if !b.len().is_multiple_of(4) {
        return false;
    }
    if base64_decode_strict(s).is_ok() {
        return true;
    }
    // Fallback for regex-only syntax where trailing non-zero pad bits might exist
    let is_b64 = |c: u8| c.is_ascii_alphanumeric() || c == b'+' || c == b'/';
    let last = b.len() - 4;
    if !b[..last].iter().copied().all(is_b64) {
        return false;
    }
    let tail = &b[last..];
    (is_b64(tail[0]) && is_b64(tail[1]) && is_b64(tail[2]) && is_b64(tail[3]))
        || (is_b64(tail[0]) && is_b64(tail[1]) && is_b64(tail[2]) && tail[3] == b'=')
        || (is_b64(tail[0]) && is_b64(tail[1]) && tail[2] == b'=' && tail[3] == b'=')
}
