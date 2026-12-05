//! Typed one-shot requests for the paired phone's Rex controls (Spec 036 §7).

use std::collections::BTreeSet;

use serde::Deserialize;
use serde_json::Value;

use super::{
    Dimensions, HOST_PROTOCOL_VERSION, HostProtocolError, rex_protocol, valid_tab_label,
    validate_request_id,
};

pub const CREATE: &str = "rex.create.v1";
pub const SESSION_ACTION: &str = "rex.session.action.v1";
pub const TAB_ACTION: &str = "rex.tab.action.v1";
pub const MAX_MEMBERS: usize = 256;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Request {
    pub id: String,
    pub operation: Operation,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Operation {
    Create(CreateParams),
    Session(SessionActionParams),
    Tab(TabActionParams),
}

#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct CreateParams {
    pub destination: Destination,
    pub idempotency_key: String,
    #[serde(default)]
    pub cols: Option<u16>,
    #[serde(default)]
    pub rows: Option<u16>,
}

#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum Destination {
    NewSession {
        name: String,
    },
    ExistingSession {
        session: String,
        #[serde(default)]
        from: Option<String>,
    },
}

#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct SessionActionParams {
    pub session: String,
    pub members: Vec<String>,
    pub action: Action,
}

#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct TabActionParams {
    pub session: String,
    pub window: String,
    pub members: Vec<String>,
    pub action: Action,
}

#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum Action {
    Close {},
    Rename { name: String },
}

impl Action {
    fn valid(&self) -> bool {
        match self {
            Self::Close {} => true,
            Self::Rename { name } => valid_name(name),
        }
    }
}

fn valid_name(name: &str) -> bool {
    name == name.trim() && valid_tab_label(name)
}

fn valid_members(members: &[String]) -> bool {
    if members.len() > MAX_MEMBERS {
        return false;
    }
    let mut seen = BTreeSet::new();
    members
        .iter()
        .all(|id| rex_protocol::valid_block_id(id) && seen.insert(id.as_str()))
}

fn valid_optional_size(cols: Option<u16>, rows: Option<u16>) -> bool {
    match (cols, rows) {
        (None, None) => true,
        (Some(c), Some(r)) => {
            (Dimensions::MIN_COLS..=Dimensions::MAX_COLS).contains(&c)
                && (Dimensions::MIN_ROWS..=Dimensions::MAX_ROWS).contains(&r)
        }
        _ => false,
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Envelope {
    v: u8,
    #[serde(rename = "type")]
    ty: String,
    request_id: String,
    method: String,
    params: Value,
}

pub(crate) fn decode(bytes: &[u8]) -> Result<Request, HostProtocolError> {
    let envelope: Envelope =
        serde_json::from_slice(bytes).map_err(|_| HostProtocolError::MalformedJson)?;
    validate_request_id(&envelope.request_id)?;
    if envelope.v != HOST_PROTOCOL_VERSION || envelope.ty != "request" {
        return Err(HostProtocolError::InvalidControlValue);
    }
    let invalid = |_| HostProtocolError::InvalidControlValue;
    let params = envelope.params;
    let operation = match envelope.method.as_str() {
        CREATE => {
            let p: CreateParams = serde_json::from_value(params).map_err(invalid)?;
            let valid_dest = match &p.destination {
                Destination::NewSession { name } => valid_name(name),
                Destination::ExistingSession { session, from } => {
                    rex_protocol::valid_session_id(session)
                        && from.as_deref().is_none_or(rex_protocol::valid_block_id)
                }
            };
            if !valid_dest
                || !rex_protocol::valid_idempotency_key(&p.idempotency_key)
                || !valid_optional_size(p.cols, p.rows)
            {
                return Err(HostProtocolError::InvalidTarget);
            }
            Operation::Create(p)
        }
        SESSION_ACTION => {
            let p: SessionActionParams = serde_json::from_value(params).map_err(invalid)?;
            if !rex_protocol::valid_session_id(&p.session)
                || !valid_members(&p.members)
                || !p.action.valid()
            {
                return Err(HostProtocolError::InvalidTarget);
            }
            Operation::Session(p)
        }
        TAB_ACTION => {
            let p: TabActionParams = serde_json::from_value(params).map_err(invalid)?;
            let members_ok = valid_members(&p.members)
                && (!matches!(p.action, Action::Close {}) || !p.members.is_empty());
            if !rex_protocol::valid_session_id(&p.session)
                || !rex_protocol::valid_window_id(&p.window)
                || !members_ok
                || !p.action.valid()
            {
                return Err(HostProtocolError::InvalidTarget);
            }
            Operation::Tab(p)
        }
        _ => return Err(HostProtocolError::InvalidControlValue),
    };
    Ok(Request {
        id: envelope.request_id,
        operation,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::host_protocol::{RpcRequest, decode_rpc_request};
    use serde_json::json;

    #[test]
    fn shared_fixture_requests_and_strict_targets() {
        let fixture: Value = serde_json::from_str(include_str!(
            "../../../protocol/fixtures/phase9/rex-v1.json"
        ))
        .unwrap();
        for (key, case) in fixture["management"].as_object().unwrap() {
            let req = &case["request"];
            assert!(
                matches!(
                    decode_rpc_request(&serde_json::to_vec(req).unwrap()),
                    Ok(RpcRequest::RexManagement(_))
                ),
                "{key}"
            );
            assert_eq!(case["response"]["request_id"], req["request_id"]);
            let mut unknown = req.clone();
            unknown["params"]["extra"] = json!(true);
            assert!(decode_rpc_request(&serde_json::to_vec(&unknown).unwrap()).is_err());
        }
        let b1 = "block:00000000-0000-7000-8000-000000000003";
        for (key, field, value) in [
            ("new_session", "idempotency_key", json!("")),
            (
                "new_session",
                "idempotency_key",
                json!("bad key with space"),
            ),
            ("new_session", "cols", json!(80)),
            ("existing_session", "cols", json!(80)),
            ("new_session", "rows", json!(0)),
            (
                "new_session",
                "destination",
                json!({"kind": "new_session", "name": " "}),
            ),
            (
                "new_session",
                "destination",
                json!({"kind": "new_session", "name": "a\nb"}),
            ),
            (
                "existing_session",
                "destination",
                json!({"kind": "existing_session", "session": "not-a-session"}),
            ),
            (
                "existing_session_from",
                "destination",
                json!({
                    "kind": "existing_session",
                    "session": "session:00000000-0000-7000-8000-000000000001",
                    "from": "window:00000000-0000-7000-8000-000000000002"
                }),
            ),
            ("close_session", "members", json!([b1, b1])),
            ("close_session", "members", json!(["not-a-block"])),
            ("close_tab", "members", json!([])),
            (
                "close_tab",
                "window",
                json!("session:00000000-0000-7000-8000-000000000001"),
            ),
            (
                "rename_tab",
                "action",
                json!({"kind": "rename", "name": " leading"}),
            ),
            (
                "close_tab",
                "action",
                json!({"kind": "close", "name": "unused"}),
            ),
        ] {
            let mut req = fixture["management"][key]["request"].clone();
            if key == "new_session" && field == "cols" {
                req["params"].as_object_mut().unwrap().remove("rows");
            }
            req["params"][field] = value;
            assert!(
                decode_rpc_request(&serde_json::to_vec(&req).unwrap()).is_err(),
                "{key}/{field}"
            );
        }
    }
}
