use cpex::prelude::{
    ContentPart, Extensions, HookHandler, Message, MessagePayload, Plugin, PluginContext, Role,
    ToolCall,
};
use serde_json::{Value, json};

use super::SqlSanitizerPlugin;

#[derive(Debug)]
enum AppError {
    PolicyDenied { plugin: String },
    PolicyUnavailable,
}

async fn run(plugin: &str, settings: Value, arguments: &mut Value) -> Result<(), AppError> {
    let mut config = SqlSanitizerPlugin::default_config(plugin);
    config.config = Some(settings);
    let plugin = SqlSanitizerPlugin::new(config);
    let payload = MessagePayload {
        message: Message {
            schema_version: "2.0".into(),
            role: Role::Assistant,
            content: vec![ContentPart::ToolCall {
                content: ToolCall {
                    tool_call_id: "call-1".into(),
                    name: "query".into(),
                    arguments: serde_json::from_value(arguments.clone()).unwrap(),
                    namespace: None,
                },
            }],
            channel: None,
        },
    };
    let result = plugin
        .handle(
            &payload,
            &Extensions::default(),
            &mut PluginContext::default(),
        )
        .await;

    if result.is_denied() {
        let violation = result.violation.expect("denial should include a violation");
        if violation.code == "policy_unavailable" {
            return Err(AppError::PolicyUnavailable);
        }
        return Err(AppError::PolicyDenied {
            plugin: plugin.config().name.clone(),
        });
    }
    if let Some(modified) = result.modified_payload {
        let calls = modified.message.get_tool_calls();
        assert_eq!(calls.len(), 1);
        *arguments = serde_json::to_value(&calls[0].arguments).unwrap();
    }
    Ok(())
}

#[tokio::test]
async fn sql_blocks_statements_and_missing_where_per_statement() {
    for sql in [
        "DROP TABLE users",
        "DELETE FROM users",
        "UPDATE users SET active=0",
        "SELECT 1 WHERE true; DELETE FROM users",
        "DELETE FROM users WHERE id=1; UPDATE users SET active=0",
    ] {
        assert!(
            matches!(
                run(
                    "sql_sanitizer",
                    json!({}),
                    &mut json!({"nested":[{"query":sql}]})
                )
                .await,
                Err(AppError::PolicyDenied { plugin }) if plugin == "sql_sanitizer"
            ),
            "{sql}"
        );
    }
}

#[tokio::test]
async fn sql_preserves_literals_and_nested_structure() {
    let mut value = json!({
        "items": [{
            "query": "SELECT '-- keep /* literal */' /* remove */ FROM users -- remove\nWHERE id=?",
            "other": "DROP"
        }],
        "query": ["SELECT 1 -- remove"]
    });
    run("sql_sanitizer", json!({"fields":["query"]}), &mut value)
        .await
        .unwrap();

    let query = value["items"][0]["query"].as_str().unwrap();
    assert!(query.contains("'-- keep /* literal */'"));
    assert!(!query.contains("remove"));
    assert_eq!(value["items"][0]["other"], "DROP");
    assert_eq!(value["query"][0], "SELECT 1  ");
}

#[tokio::test]
async fn sql_interpolation_and_malformed_input() {
    assert!(matches!(
        run(
            "sql_sanitizer",
            json!({"require_parameterization":true}),
            &mut json!({"q":"SELECT * FROM users WHERE id={id}"})
        )
        .await,
        Err(AppError::PolicyDenied { plugin }) if plugin == "sql_sanitizer"
    ));
    assert!(matches!(
        run(
            "sql_sanitizer",
            json!({}),
            &mut json!({"q":"SELECT 1 /* unfinished"})
        )
        .await,
        Err(AppError::PolicyUnavailable)
    ));
}
