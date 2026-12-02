use std::collections::HashMap;

use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::Value;

#[derive(Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub(super) struct SqlSanitizerConfig {
    fields: Option<Vec<String>>,
    blocked_statements: Vec<String>,
    block_delete_without_where: bool,
    block_update_without_where: bool,
    strip_comments: bool,
    require_parameterization: bool,
    block_on_violation: bool,
}

impl Default for SqlSanitizerConfig {
    fn default() -> Self {
        Self {
            fields: None,
            blocked_statements: ["DROP", "TRUNCATE", "ALTER", "GRANT", "REVOKE"]
                .map(|statement| format!(r"\b{statement}\b"))
                .to_vec(),
            block_delete_without_where: true,
            block_update_without_where: true,
            strip_comments: true,
            require_parameterization: false,
            block_on_violation: true,
        }
    }
}

fn visit_strings(value: &mut Value, key: &str, f: &mut impl FnMut(&str, &mut String)) {
    match value {
        Value::String(s) => f(key, s),
        Value::Array(a) => {
            for v in a {
                visit_strings(v, key, f)
            }
        }
        Value::Object(o) => {
            for (k, v) in o {
                visit_strings(v, k, f)
            }
        }
        _ => {}
    }
}

pub(super) enum Decision {
    Allow,
    Modify,
    Deny,
}

pub(super) struct EvaluationError;

pub(super) struct SqlSanitizer {
    config: SqlSanitizerConfig,
    blocked: Vec<Regex>,
    delete: Regex,
    update: Regex,
    where_re: Regex,
}

impl SqlSanitizer {
    pub(super) fn new(settings: Option<&Value>) -> Result<Self, String> {
        let config = match settings {
            Some(settings) => SqlSanitizerConfig::deserialize(settings),
            None => Ok(SqlSanitizerConfig::default()),
        }
        .map_err(|error| error.to_string())?;
        let blocked = config
            .blocked_statements
            .iter()
            .map(|pattern| Regex::new(&format!("(?i){pattern}")).map_err(|error| error.to_string()))
            .collect::<Result<_, _>>()?;
        Ok(Self {
            config,
            blocked,
            delete: Regex::new(r"(?i)\bDELETE\s+FROM\b").unwrap(),
            update: Regex::new(r"(?i)\bUPDATE\s+\w+").unwrap(),
            where_re: Regex::new(r"(?i)\bWHERE\b").unwrap(),
        })
    }
    pub(super) fn evaluate(
        &self,
        arguments: &mut HashMap<String, Value>,
    ) -> Result<Decision, EvaluationError> {
        let mut changed = false;
        let mut violation = false;
        let mut malformed = false;
        let mut inspect = |key: &str, text: &mut String| {
            if self
                .config
                .fields
                .as_ref()
                .is_some_and(|f| !f.iter().any(|k| k == key))
            {
                return;
            }
            let Some((clean, code)) = lex(text) else {
                malformed = true;
                return;
            };
            for stmt in code.split(';') {
                violation |= self.blocked.iter().any(|p| p.is_match(stmt))
                    || (self.config.block_delete_without_where
                        && self.delete.is_match(stmt)
                        && !self.where_re.is_match(stmt))
                    || (self.config.block_update_without_where
                        && self.update.is_match(stmt)
                        && !self.where_re.is_match(stmt));
            }
            violation |= self.config.require_parameterization
                && (text.contains('+')
                    || text.contains("%.")
                    || (text.contains('{') && text.contains('}')));
            if self.config.strip_comments && *text != clean {
                *text = clean;
                changed = true;
            }
        };
        for (key, value) in arguments {
            visit_strings(value, key, &mut inspect);
        }
        if malformed {
            return Err(EvaluationError);
        }
        Ok(if violation && self.config.block_on_violation {
            Decision::Deny
        } else if changed {
            Decision::Modify
        } else {
            Decision::Allow
        })
    }
}

/// Keep literals intact in output but mask them for keyword matching. Replace comments with space.
fn lex(text: &str) -> Option<(String, String)> {
    let chars: Vec<char> = text.chars().collect();
    let mut clean = String::new();
    let mut code = String::new();
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        if c == '\'' || c == '"' || c == '`' {
            let quote = c;
            clean.push(c);
            code.push(' ');
            i += 1;
            let mut closed = false;
            while i < chars.len() {
                let c = chars[i];
                clean.push(c);
                code.push(' ');
                i += 1;
                if c == '\\' && i < chars.len() {
                    clean.push(chars[i]);
                    code.push(' ');
                    i += 1;
                    continue;
                }
                if c == quote {
                    if chars.get(i) == Some(&quote) {
                        clean.push(quote);
                        code.push(' ');
                        i += 1;
                    } else {
                        closed = true;
                        break;
                    }
                }
            }
            if !closed {
                return None;
            }
        } else if c == '-' && chars.get(i + 1) == Some(&'-') {
            i += 2;
            while i < chars.len() && chars[i] != '\n' {
                i += 1;
            }
            clean.push(' ');
            code.push(' ');
        } else if c == '/' && chars.get(i + 1) == Some(&'*') {
            i += 2;
            let mut depth = 1;
            while i < chars.len() && depth > 0 {
                if chars[i] == '/' && chars.get(i + 1) == Some(&'*') {
                    depth += 1;
                    i += 2;
                } else if chars[i] == '*' && chars.get(i + 1) == Some(&'/') {
                    depth -= 1;
                    i += 2;
                } else {
                    i += 1;
                }
            }
            if depth != 0 {
                return None;
            }
            clean.push(' ');
            code.push(' ');
        } else {
            clean.push(c);
            code.push(c);
            i += 1;
        }
    }
    Some((clean, code))
}
