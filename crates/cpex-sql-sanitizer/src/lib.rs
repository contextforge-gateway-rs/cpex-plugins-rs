use cpex::prelude::{
    CmfHook, ContentPart, Extensions, HookHandler, MessagePayload, Plugin, PluginConfig,
    PluginContext, PluginMode, PluginResult, PluginViolation,
};

mod sql;

use sql::{Decision, SqlSanitizer, SqlSanitizerConfig};

#[cfg(test)]
mod tests;

pub struct SqlSanitizerPlugin {
    config: PluginConfig,
    evaluator: Result<SqlSanitizer, String>,
}

impl SqlSanitizerPlugin {
    pub fn default_config(name: impl Into<String>) -> PluginConfig {
        PluginConfig {
            name: name.into(),
            kind: "builtin".into(),
            hooks: vec!["cmf.tool_pre_invoke".into()],
            mode: PluginMode::Sequential,
            priority: 10,
            config: Some(
                serde_json::to_value(SqlSanitizerConfig::default())
                    .expect("SqlSanitizerConfig is always serializable"),
            ),
            ..Default::default()
        }
    }

    pub fn new(config: PluginConfig) -> Self {
        let evaluator = SqlSanitizer::new(config.config.as_ref());
        Self { config, evaluator }
    }
}

impl Plugin for SqlSanitizerPlugin {
    fn config(&self) -> &PluginConfig {
        &self.config
    }
}

impl HookHandler<CmfHook> for SqlSanitizerPlugin {
    async fn handle(
        &self,
        payload: &MessagePayload,
        _extensions: &Extensions,
        _ctx: &mut PluginContext,
    ) -> PluginResult<MessagePayload> {
        let mut modified = payload.clone();
        let mut changed = false;
        let mut denied = false;

        for part in &mut modified.message.content {
            let ContentPart::ToolCall { content } = part else {
                continue;
            };
            let evaluator = match &self.evaluator {
                Ok(evaluator) => evaluator,
                Err(error) => {
                    return PluginResult::deny(
                        PluginViolation::new(
                            "policy_unavailable",
                            "Invalid SQL sanitizer configuration",
                        )
                        .with_description(error.clone()),
                    );
                }
            };

            match evaluator.evaluate(&mut content.arguments) {
                Ok(Decision::Allow) => {}
                Ok(Decision::Modify) => changed = true,
                Ok(Decision::Deny) => denied = true,
                Err(_) => {
                    return PluginResult::deny(PluginViolation::new(
                        "policy_unavailable",
                        "Malformed SQL input",
                    ));
                }
            }
        }

        if denied {
            PluginResult::deny(PluginViolation::new(
                "sql_policy_violation",
                "SQL input violates the configured policy",
            ))
        } else if changed {
            PluginResult::modify_payload(modified)
        } else {
            PluginResult::allow()
        }
    }
}
