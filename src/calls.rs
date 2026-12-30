use crate::{device_binding::BindingStamp, oauth_issuer::TransferGrant};
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct CallOrigin {
    pub(crate) family: Uuid,
    pub(crate) client_id_digest: [u8; 32],
}
impl CallOrigin {
    pub(crate) fn from_grant(grant: &TransferGrant) -> Self {
        Self {
            family: grant.family,
            client_id_digest: crate::wire::digest(&grant.client_id),
        }
    }
}
fn is_false(value: &bool) -> bool {
    !*value
}
fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}
use crate::wire::fail;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::time::{SystemTime, UNIX_EPOCH};
use uuid::Uuid;

#[derive(Clone, Serialize, Deserialize)]
pub struct RecordedCall {
    pub id: Uuid,
    pub device: Uuid,
    pub tool: String,
    pub created: u64,
    pub status: String,
    pub deferred: bool,
    pub result: Option<Value>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub(crate) ephemeral_result: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) origin: Option<CallOrigin>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) finished_at: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) duration_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub(crate) outcome_uncertain: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) binding_stamp: Option<BindingStamp>,
}
impl RecordedCall {
    pub fn new(id: Uuid, device: Uuid, tool: String) -> Self {
        Self {
            id,
            device,
            tool,
            created: SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs(),
            status: "pending".into(),
            deferred: false,
            result: None,
            ephemeral_result: false,
            origin: None,
            finished_at: None,
            duration_ms: None,
            outcome_uncertain: false,
            binding_stamp: None,
        }
    }
    pub fn terminal(&self) -> bool {
        matches!(self.status.as_str(), "completed" | "failed" | "interrupted")
    }
    pub fn interrupt(&mut self) {
        if !self.terminal() {
            self.outcome_uncertain = self.ephemeral_result && self.status == "executing";
            self.status = "interrupted".into();
            if self.ephemeral_result {
                self.result = None;
                self.finished_at = Some(now_secs());
                self.duration_ms = None;
            } else {
                self.result = Some(fail(
                    "execution outcome is uncertain after interruption; do not retry automatically",
                ));
            }
        }
    }
    pub fn overview(&self) -> Value {
        let mut value = json!({"call_id":self.id,"device_id":self.device,"tool_name":self.tool,"status":self.status,"created_at":self.created});
        if self.outcome_uncertain {
            value["outcome_uncertain"] = json!(true);
        }
        if self.ephemeral_result {
            value["finished_at"] = json!(self.finished_at);
            value["duration_ms"] = json!(self.duration_ms);
        }
        value
    }
    pub(crate) fn finish_metadata(&mut self, duration_ms: Option<u64>) {
        self.finished_at = Some(now_secs());
        self.duration_ms = duration_ms;
    }
    pub fn as_tool_result(&self) -> Value {
        let mut value = json!({"content":[{"type":"text","text":format!("Remote call {}: {}",self.id,self.status)}],"structuredContent":{"call_id":self.id,"device_id":self.device,"status":self.status,"result":self.result}});
        if self.outcome_uncertain {
            value["structuredContent"]["outcome_uncertain"] = json!(true);
        }
        if self.ephemeral_result && self.terminal() {
            let available = self.result.is_some();
            value["structuredContent"]["result_availability"] = json!(if available {
                "available"
            } else {
                "expired_or_unavailable"
            });
            value["structuredContent"]["finished_at"] = json!(self.finished_at);
            value["structuredContent"]["duration_ms"] = json!(self.duration_ms);
            if !available {
                let guidance = if self.status == "interrupted" {
                    "Execution was interrupted; outcome may be uncertain. Do not automatically retry."
                } else {
                    "The ephemeral result has expired or is unavailable. The durable status remains; do not automatically repeat the operation."
                };
                value["content"][0]["text"] = json!(format!(
                    "Remote call {}: {}. {}",
                    self.id, self.status, guidance
                ));
            }
        }
        if let Some(result) = self.result.as_ref().filter(|_| self.terminal()) {
            project_result_content(&mut value, result);
        }
        value
    }
}

// Retain the existing structured polling envelope for compatible clients,
// but expose the actual authorized output in standard MCP content. For
// plain-text first blocks, include it in the status block as well so even
// clients that display only the first text block can see the result.
fn plain_text(block: &Value) -> Option<&str> {
    if block.as_object().is_some_and(|fields| fields.len() == 2) && block["type"] == "text" {
        block["text"].as_str()
    } else {
        None
    }
}

fn project_result_content(wrapper: &mut Value, result: &Value) {
    let blocks = result.get("content").and_then(Value::as_array);
    let outer = wrapper["content"].as_array_mut().expect("status block");
    if let Some(blocks) = blocks.filter(|blocks| !blocks.is_empty()) {
        // A legacy or malformed agent response must not invalidate the
        // polling envelope. Do not synthesize media or trust unknown blocks.
        // Most file/terminal output is one plain text block; avoid a second
        // large JSON decode/copy in that common case.
        if blocks.iter().any(|block| plain_text(block).is_none())
            && serde_json::from_value::<Vec<rmcp::model::ContentBlock>>(json!(blocks)).is_err()
        {
            outer.push(json!({
                "type":"text",
                "text":"Output content is not a supported MCP block; see structuredContent.result."
            }));
            return;
        }
        if let Some(text) = plain_text(&blocks[0]) {
            let status = outer[0]["text"].as_str().unwrap_or_default();
            outer[0]["text"] = json!(format!("{status}\n\n{text}"));
            outer.extend(blocks.iter().skip(1).cloned());
        } else {
            outer.extend(blocks.iter().cloned());
        }
    }
    if let Some(structured) = result.get("structuredContent").filter(|v| !v.is_null()) {
        // Tool metadata (such as process status/exit code) can be meaningful
        // even when stdout is already present. Make it text-client accessible
        // too, but avoid appending an identical serialized native text block.
        let rendered = structured.to_string();
        let already_visible = blocks.is_some_and(|blocks| {
            blocks
                .iter()
                .any(|block| plain_text(block) == Some(rendered.as_str()))
        });
        if !already_visible {
            let status = outer[0]["text"].as_str().unwrap_or_default();
            outer[0]["text"] = json!(format!("{status}\n\nStructured result: {rendered}"));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn deferred_text_is_visible_in_standard_content_and_preserves_envelope() {
        let mut call = RecordedCall::new(Uuid::new_v4(), Uuid::new_v4(), "read_file".into());
        call.ephemeral_result = true;
        call.status = "completed".into();
        let native = json!({
            "content":[{"type":"text","text":"fixture output"}],
            "structuredContent":{"value":42}
        });
        call.result = Some(native.clone());
        let result = call.as_tool_result();
        let text = result["content"][0]["text"].as_str().unwrap();
        assert!(text.contains("fixture output"));
        assert!(text.contains("\"value\":42"));
        assert_eq!(result["structuredContent"]["result"], native);
        assert_eq!(
            result["structuredContent"]["result_availability"],
            "available"
        );
        assert_eq!(result["structuredContent"]["call_id"], json!(call.id));
        assert!(serde_json::from_value::<rmcp::model::CallToolResult>(result).is_ok());
        call.status = "executing".into();
        let pending = call.as_tool_result();
        assert!(!pending["content"].to_string().contains("fixture output"));
        call.status = "completed".into();
        call.result = None;
        let unavailable = call.as_tool_result();
        assert_eq!(
            unavailable["structuredContent"]["result_availability"],
            "expired_or_unavailable"
        );
        assert!(
            !unavailable["content"]
                .to_string()
                .contains("fixture output")
        );
    }

    #[test]
    fn deferred_errors_structured_only_and_rich_blocks_remain_readable() {
        let mut call = RecordedCall::new(Uuid::new_v4(), Uuid::new_v4(), "ping".into());
        call.status = "failed".into();
        let failed = fail("fixture error");
        call.result = Some(failed.clone());
        let value = call.as_tool_result();
        let text = value["content"][0]["text"].as_str().unwrap();
        assert!(text.contains("fixture error"));
        assert_eq!(value["structuredContent"]["result"], failed);
        call.status = "completed".into();
        call.result = Some(json!({"content":[],"structuredContent":{"pid":42}}));
        let structured = call.as_tool_result();
        let text = structured["content"][0]["text"].as_str().unwrap();
        assert!(text.contains("\"pid\":42"));
        let rich = json!({
            "content":[{"type":"image","data":"YQ==","mimeType":"image/png"},
                       {"type":"text","text":"caption"}]
        });
        call.result = Some(rich.clone());
        let value = call.as_tool_result();
        assert_eq!(value["content"][1], rich["content"][0]);
        assert_eq!(value["content"][2], rich["content"][1]);
        assert_eq!(value["structuredContent"]["result"], rich);
        assert!(serde_json::from_value::<rmcp::model::CallToolResult>(value).is_ok());
    }
}
