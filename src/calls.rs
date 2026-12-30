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
        value
    }
}
