//! Android v1's owner-only transport contract. No shell, file, shared runtime,
//! family retention or desktop protocol capability is implied by these tools.
use super::{Tool, Value, json, tool};

pub(super) const TOOLS: &[&str] = &[
    "android_list_apps",
    "android_open_app",
    "android_snapshot",
    "android_action",
    "android_batch",
    "android_status",
    "android_cancel",
];

pub(super) fn is_tool(name: &str) -> bool {
    TOOLS.contains(&name)
}

fn text(v: &Value, max: usize) -> bool {
    v.as_str()
        .is_some_and(|s| !s.is_empty() && s.len() <= max && !s.contains('\0'))
}
fn coordinates(v: &Value) -> bool {
    v.as_i64().is_some_and(|v| (0..=32767).contains(&v))
}
fn only(v: &Value, keys: &[&str]) -> bool {
    v.as_object()
        .is_some_and(|obj| obj.keys().all(|k| keys.contains(&k.as_str())))
}
fn action(v: &Value, keys: &[&str]) -> bool {
    if !only(v, keys) {
        return false;
    }
    let valid = match v["action"].as_str() {
        Some("click" | "long_click") => text(&v["nodeId"], 128),
        Some("set_text") => {
            text(&v["nodeId"], 128)
                && v["text"]
                    .as_str()
                    .is_some_and(|s| s.len() <= 16384 && !s.contains('\0'))
        }
        Some("tap") => coordinates(&v["x"]) && coordinates(&v["y"]),
        Some("swipe") => {
            coordinates(&v["x"])
                && coordinates(&v["y"])
                && coordinates(&v["x2"])
                && coordinates(&v["y2"])
                && v.get("durationMs")
                    .is_none_or(|d| d.as_u64().is_some_and(|d| (50..=1000).contains(&d)))
        }
        Some("back" | "home") => true,
        _ => false,
    };
    valid && v.get("nodeId").is_none_or(|x| text(x, 128))
}
const ACTION_KEYS: &[&str] = &[
    "action",
    "nodeId",
    "text",
    "x",
    "y",
    "x2",
    "y2",
    "durationMs",
];
pub(super) fn valid(name: &str, args: &Value) -> bool {
    match name {
        "android_list_apps" | "android_status" | "android_cancel" => only(args, &[]),
        "android_open_app" => {
            only(args, &["packageName"])
                && text(&args["packageName"], 255)
                && args["packageName"].as_str().is_some_and(|s| {
                    s.contains('.')
                        && s.bytes()
                            .all(|c| c.is_ascii_alphanumeric() || c == b'_' || c == b'.')
                })
        }
        "android_snapshot" => {
            only(args, &["screenshot"]) && args.get("screenshot").is_none_or(Value::is_boolean)
        }
        "android_action" => {
            let mut keys = ACTION_KEYS.to_vec();
            keys.push("revision");
            text(&args["revision"], 128) && action(args, &keys)
        }
        "android_batch" => {
            only(args, &["revision", "actions"])
                && text(&args["revision"], 128)
                && args["actions"].as_array().is_some_and(|xs| {
                    (1..=8).contains(&xs.len()) && xs.iter().all(|v| action(v, ACTION_KEYS))
                })
        }
        _ => false,
    }
}
pub(super) fn tools() -> Vec<Tool> {
    let device = json!({"type":"string","description":"Exact UUID from list_devices (Android owner device)."});
    let mut action_props = json!({
        "action":{"type":"string","enum":["click","long_click","set_text","tap","swipe","back","home"]},
        "nodeId":{"type":"string","description":"Visible node ID from the current snapshot"},
        "text":{"type":"string","description":"Text for a non-sensitive editable field"},
        "x":{"type":"integer"},"y":{"type":"integer"},"x2":{"type":"integer"},"y2":{"type":"integer"},
        "durationMs":{"type":"integer","minimum":50,"maximum":1000}
    });
    let batch_items = json!({"type":"object","properties":action_props,"required":["action"],"additionalProperties":false});
    action_props["deviceId"] = device.clone();
    action_props["revision"] = json!({"type":"string","description":"Current page revision returned by Android snapshot."});
    vec![
        tool(
            "android_list_apps",
            "List launchable apps on the paired, locally enabled Android device.",
            json!({"deviceId":device}),
            vec!["deviceId"],
        ),
        tool(
            "android_open_app",
            "Open a launchable Android app by package name.",
            json!({"deviceId":device,"packageName":{"type":"string"}}),
            vec!["deviceId", "packageName"],
        ),
        tool(
            "android_snapshot",
            "Observe the current visible Android screen as an accessibility tree; optionally request an on-demand screenshot. Protected/locked windows are not accessible.",
            json!({"deviceId":device,"screenshot":{"type":"boolean","default":false}}),
            vec!["deviceId"],
        ),
        tool(
            "android_action",
            "Interact with the currently visible Android UI using the exact snapshot revision. A changed page requires another observation.",
            action_props,
            vec!["deviceId", "revision", "action"],
        ),
        tool(
            "android_batch",
            "Perform up to eight Android actions against the observed page, stopping when the page revision changes. Do not retry a partially completed batch.",
            json!({"deviceId":device,"revision":{"type":"string"},"actions":{"type":"array","items":batch_items,"minItems":1,"maxItems":8}}),
            vec!["deviceId", "revision", "actions"],
        ),
        tool(
            "android_status",
            "Read current Android remote-control readiness.",
            json!({"deviceId":device}),
            vec!["deviceId"],
        ),
        tool(
            "android_cancel",
            "Best-effort cancellation on the next dispatch. This does not interrupt an already executing gesture; use local Stop for immediate control shutdown.",
            json!({"deviceId":device}),
            vec!["deviceId"],
        ),
    ]
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn android_tools_reject_invalid_contracts() {
        assert!(valid("android_snapshot", &json!({})));
        assert!(valid("android_snapshot", &json!({"screenshot":true})));
        assert!(!valid("android_snapshot", &json!({"screenshot":"true"})));
        assert!(!valid("android_status", &json!({"deviceId":"injected"})));
        assert!(!valid("start_process", &json!({})));
        assert!(valid(
            "android_action",
            &json!({"revision":"r1","action":"tap","x":10,"y":20})
        ));
        assert!(!valid(
            "android_action",
            &json!({"action":"click","nodeId":"n"})
        ));
        assert!(!valid(
            "android_action",
            &json!({"revision":"r1","action":"tap","x":-1,"y":20})
        ));
        assert!(!valid(
            "android_batch",
            &json!({"revision":"r1","actions":[]})
        ));
        assert!(valid(
            "android_batch",
            &json!({"revision":"r1","actions":[{"action":"click","nodeId":"n"}]})
        ));
        assert!(!valid(
            "android_batch",
            &json!({"revision":"r1","actions":[{"action":"shell"}]})
        ));
        // Verify the exact dispatch gate used at both queue admission and
        // native wire exchange, including preexisting desktop tools.
        use crate::wire::AccessMode;
        let desktop = AccessMode::FullCurrentAccountV1;
        let android = AccessMode::AndroidAccessibilityV1;
        for tool in TOOLS {
            assert!(!super::super::runtime_tool_for(desktop, tool, &json!({})));
        }
        assert!(super::super::runtime_tool_for(
            android,
            "android_status",
            &json!({})
        ));
        assert!(!super::super::runtime_tool_for(
            android,
            "start_process",
            &json!({"command":"echo synthetic"})
        ));
        assert!(!super::super::runtime_tool_for(
            android,
            "read_file",
            &json!({"path":"fixture"})
        ));
        assert!(!super::super::runtime_tool_for(
            android,
            "get_file_info",
            &json!({"path":"fixture"})
        ));
        assert!(!super::super::runtime_tool_for(
            android,
            "shutdown",
            &json!({})
        ));
    }
}
